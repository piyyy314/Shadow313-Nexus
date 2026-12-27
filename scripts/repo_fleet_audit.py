#!/usr/bin/env python3
"""Read-only inventory of an owner's GitHub repositories and open pull requests."""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Iterable

API_ROOT = "https://api.github.com"
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_PAGES = 1000
MAX_WORKERS = 32
USER_AGENT = "Shadow313-NEXUS-Repo-Fleet-Audit/1.0"


class GitHubApiError(RuntimeError):
    """Raised when GitHub returns a non-retryable API error."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Prevent Authorization headers from following redirects to another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHubClient:
    def __init__(self, token: str | None = None, timeout: int = 30, retries: int = 3):
        self.token = token
        self.timeout = timeout
        self.retries = retries
        self._opener = urllib.request.build_opener(_NoRedirect())

    def get_json(self, path: str) -> Any:
        # All requests use the fixed GitHub API origin. Never accept an absolute
        # URL: the bearer token must not be sent to an arbitrary host.
        parsed = urllib.parse.urlsplit(path)
        if parsed.scheme or parsed.netloc or not path.startswith("/") or path.startswith("//") or parsed.fragment:
            raise GitHubApiError("Refusing a non-relative GitHub API path")
        url = f"{API_ROOT}{path}"
        for attempt in range(self.retries + 1):
            headers = {
                "Accept": "application/vnd.github+json",
                "User-Agent": USER_AGENT,
                "X-GitHub-Api-Version": "2022-11-28",
            }
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            request = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with self._opener.open(request, timeout=self.timeout) as response:
                    body = response.read(MAX_RESPONSE_BYTES + 1)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise GitHubApiError(f"GitHub API response exceeded {MAX_RESPONSE_BYTES} bytes")
                    try:
                        return json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise GitHubApiError(
                            f"GitHub API returned malformed JSON for {url}: {exc}"
                        ) from exc
            except urllib.error.HTTPError as exc:
                retry_after = exc.headers.get("Retry-After")
                remaining = exc.headers.get("X-RateLimit-Remaining")
                reset = exc.headers.get("X-RateLimit-Reset")
                # Read only a bounded prefix before classifying secondary rate
                # limits; GitHub may omit Retry-After and leave primary quota.
                detail = exc.read(1001).decode("utf-8", errors="replace")[:1000]
                lower_detail = detail.lower()
                secondary_limited = (
                    "secondary rate limit" in lower_detail
                    or "abuse detection" in lower_detail
                )
                rate_limited = exc.code == 429 or (
                    exc.code == 403
                    and (
                        remaining == "0"
                        or retry_after is not None
                        or secondary_limited
                    )
                )
                retry_delay = None
                if rate_limited:
                    if retry_after:
                        try:
                            retry_delay = max(1, int(retry_after))
                        except ValueError:
                            try:
                                retry_at = parsedate_to_datetime(retry_after)
                                if retry_at.tzinfo is None:
                                    retry_at = retry_at.replace(tzinfo=timezone.utc)
                                retry_delay = max(1, int(retry_at.timestamp() - time.time()) + 1)
                            except (TypeError, ValueError, OverflowError):
                                retry_delay = None
                    if retry_delay is None and reset and reset.isdigit():
                        retry_delay = max(1, int(reset) - int(time.time()) + 1)
                    if retry_delay is None:
                        # GitHub recommends waiting at least one minute for a
                        # secondary rate limit without Retry-After metadata.
                        retry_delay = 60
                elif exc.code in {500, 502, 503, 504}:
                    retry_delay = min(2**attempt, 15)

                if retry_delay is not None and attempt < self.retries:
                    exc.close()
                    time.sleep(retry_delay)
                    continue
                raise GitHubApiError(f"GitHub API {exc.code} for {url}: {detail}") from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt < self.retries:
                    time.sleep(min(2 ** attempt, 15))
                    continue
                raise GitHubApiError(f"Network error for {url}: {exc}") from exc
        raise GitHubApiError(f"Retries exhausted for {url}")

    def paginate(self, path: str) -> list[dict[str, Any]]:
        separator = "&" if "?" in path else "?"
        results: list[dict[str, Any]] = []
        page = 1
        while page <= MAX_PAGES:
            payload = self.get_json(f"{path}{separator}per_page=100&page={page}")
            if not isinstance(payload, list):
                raise GitHubApiError(f"Expected a list response from {path}")
            results.extend(item for item in payload if isinstance(item, dict))
            if len(payload) < 100:
                return results
            page += 1
        raise GitHubApiError(f"Pagination exceeded the safety limit of {MAX_PAGES} pages")

    def list_owned_repositories(self, owner: str) -> list[dict[str, Any]]:
        # An authenticated inventory is token-scoped. Never silently fall back
        # to the public-only endpoint after an authenticated API failure.
        if self.token:
            repos = self.paginate("/user/repos?affiliation=owner,collaborator,organization_member&sort=updated")
            return [
                repo for repo in repos
                if (repo.get("owner") or {}).get("login", "").lower() == owner.lower()
            ]
        return self.paginate(f"/users/{urllib.parse.quote(owner)}/repos?type=owner&sort=updated")

    def list_open_pull_requests(self, full_name: str) -> list[dict[str, Any]]:
        return self.paginate(f"/repos/{full_name}/pulls?state=open&sort=updated&direction=desc")

    def list_branches(self, full_name: str) -> list[dict[str, Any]]:
        return self.paginate(f"/repos/{full_name}/branches")


def parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def summarize(
    repositories: Iterable[dict[str, Any]],
    stale_days: int = 30,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or datetime.now(timezone.utc)
    repo_rows = list(repositories)
    total_prs = 0
    stale_prs = 0
    repos_with_prs = 0
    for repo in repo_rows:
        prs = repo.get("pull_requests") or []
        repo["open_pr_count"] = len(prs)
        repo["stale_pr_count"] = 0
        if prs:
            repos_with_prs += 1
        for pr in prs:
            total_prs += 1
            updated = parse_timestamp(pr.get("updated_at"))
            age = (current - updated).days if updated else None
            pr["days_since_update"] = age
            pr["stale"] = age is not None and age >= stale_days
            if pr["stale"]:
                repo["stale_pr_count"] += 1
                stale_prs += 1
    return {
        "generated_at": current.isoformat().replace("+00:00", "Z"),
        "stale_after_days": stale_days,
        "repository_count": len(repo_rows),
        "fork_count": sum(bool(repo.get("fork")) for repo in repo_rows),
        "archived_count": sum(bool(repo.get("archived")) for repo in repo_rows),
        "repositories_with_open_prs": repos_with_prs,
        "open_pr_count": total_prs,
        "stale_open_pr_count": stale_prs,
        "error_count": sum(bool(repo.get("error")) for repo in repo_rows),
        "repositories": sorted(repo_rows, key=lambda row: row.get("full_name", "").lower()),
    }


def scan_repository(
    client: GitHubClient,
    metadata: dict[str, Any],
    include_branches: bool,
) -> dict[str, Any]:
    full_name = metadata.get("full_name") or ""
    row = {
        "full_name": full_name,
        "html_url": metadata.get("html_url"),
        "fork": bool(metadata.get("fork")),
        "parent": (metadata.get("parent") or {}).get("full_name"),
        "archived": bool(metadata.get("archived")),
        "default_branch": metadata.get("default_branch"),
        "updated_at": metadata.get("updated_at"),
        "pushed_at": metadata.get("pushed_at"),
        "open_issues_count": metadata.get("open_issues_count"),
        "pull_requests": [],
    }
    try:
        prs = client.list_open_pull_requests(full_name)
        row["pull_requests"] = [{
            "number": pr.get("number"),
            "title": pr.get("title"),
            "url": pr.get("html_url"),
            "author": (pr.get("user") or {}).get("login"),
            "draft": bool(pr.get("draft")),
            "created_at": pr.get("created_at"),
            "updated_at": pr.get("updated_at"),
            "head_ref": (pr.get("head") or {}).get("ref"),
            "head_sha": (pr.get("head") or {}).get("sha"),
            "base_ref": (pr.get("base") or {}).get("ref"),
            "mergeable": pr.get("mergeable"),
            "mergeable_state": pr.get("mergeable_state"),
        } for pr in prs]
        if include_branches:
            branches = client.list_branches(full_name)
            row["branch_count"] = len(branches)
            row["branches"] = [{
                "name": branch.get("name"),
                "protected": branch.get("protected"),
                "sha": (branch.get("commit") or {}).get("sha"),
            } for branch in branches]
    except GitHubApiError as exc:
        row["error"] = str(exc)
    return row


def build_report(
    owner: str,
    token: str | None,
    stale_days: int = 30,
    workers: int = 8,
    include_branches: bool = False,
) -> dict[str, Any]:
    client = GitHubClient(token=token)
    try:
        metadata = client.list_owned_repositories(owner)
    except GitHubApiError as exc:
        report = summarize([])
        report.update({
            "owner": owner,
            "read_only": True,
            "auth_mode": "token_scoped" if token else "unauthenticated_public_only",
            "inventory_scope": "repositories_visible_to_supplied_token" if token else "public_repositories_only",
            "inventory_complete": False,
            "inventory_error": str(exc),
            "error_count": 1,
            "warnings": ["Repository inventory failed; no partial or fallback inventory is reported."],
        })
        return report
    rows: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max(1, workers), MAX_WORKERS)) as pool:
        futures = [
            pool.submit(scan_repository, client, repo, include_branches)
            for repo in metadata
        ]
        for future in concurrent.futures.as_completed(futures):
            rows.append(future.result())
    report = summarize(rows, stale_days=stale_days)
    report["owner"] = owner
    report["read_only"] = True
    report["auth_mode"] = "token_scoped" if token else "unauthenticated_public_only"
    report["inventory_scope"] = (
        "repositories_visible_to_supplied_token" if token else "public_repositories_only"
    )
    # GitHub does not expose a reliable way to prove that a fine-grained token
    # can see every repository owned by the account. Never label this complete.
    report["inventory_complete"] = False
    report["warnings"] = (
        [
            "Token-scoped inventory only: GitHub returns repositories the supplied token is authorized to read. "
            "Completeness across all private repositories cannot be independently verified."
        ]
        if token
        else [
            "No GH_TOKEN supplied: only public repositories are visible and the "
            "unauthenticated API rate limit is low. This is not a complete account inventory."
        ]
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True, help="GitHub user account to inventory")
    parser.add_argument(
        "--token-env",
        default="GH_TOKEN",
        help="Environment variable holding a read-only GitHub token",
    )
    parser.add_argument("--stale-days", type=int, default=30)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--include-branches", action="store_true")
    parser.add_argument("--output", default="repo-fleet-audit.json")
    args = parser.parse_args(argv)
    if args.stale_days < 1 or args.workers < 1:
        parser.error("--stale-days and --workers must be positive integers")
    token = os.environ.get(args.token_env)
    report = build_report(args.owner, token, args.stale_days, args.workers, args.include_branches)
    output = Path(args.output)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "repositories"}, indent=2))
    print(f"Report written to {output}")
    return 1 if report["error_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
