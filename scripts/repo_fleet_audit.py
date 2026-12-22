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
from pathlib import Path
from typing import Any, Iterable

API_ROOT = "https://api.github.com"
USER_AGENT = "Shadow313-NEXUS-Repo-Fleet-Audit/1.0"


class GitHubApiError(RuntimeError):
    """Raised when GitHub returns a non-retryable API error."""


class GitHubClient:
    def __init__(self, token: str | None = None, timeout: int = 30, retries: int = 3):
        self.token = token
        self.timeout = timeout
        self.retries = retries

    def get_json(self, path: str) -> Any:
        url = path if path.startswith("https://") else f"{API_ROOT}{path}"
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
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                retry_after = exc.headers.get("Retry-After")
                remaining = exc.headers.get("X-RateLimit-Remaining")
                reset = exc.headers.get("X-RateLimit-Reset")
                rate_limited = exc.code == 429 or (
                    exc.code == 403 and (remaining == "0" or retry_after is not None)
                )
                if rate_limited and attempt < self.retries:
                    delay = int(retry_after) if retry_after and retry_after.isdigit() else 2
                    if reset and reset.isdigit() and not retry_after:
                        delay = max(1, int(reset) - int(time.time()) + 1)
                    time.sleep(min(delay, 120))
                    continue
                detail = exc.read().decode("utf-8", errors="replace")[:1000]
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
        while True:
            payload = self.get_json(f"{path}{separator}per_page=100&page={page}")
            if not isinstance(payload, list):
                raise GitHubApiError(f"Expected a list response from {path}")
            results.extend(item for item in payload if isinstance(item, dict))
            if len(payload) < 100:
                return results
            page += 1

    def list_owned_repositories(self, owner: str) -> list[dict[str, Any]]:
        # /user/repos includes private repositories when a suitable token is supplied.
        if self.token:
            try:
                repos = self.paginate("/user/repos?affiliation=owner&sort=updated")
                owned = [
                    repo for repo in repos
                    if (repo.get("owner") or {}).get("login", "").lower() == owner.lower()
                ]
                if owned:
                    return owned
            except GitHubApiError:
                # A fine-grained token may be limited to selected repositories.
                pass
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
    metadata = client.list_owned_repositories(owner)
    rows: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [
            pool.submit(scan_repository, client, repo, include_branches)
            for repo in metadata
        ]
        for future in concurrent.futures.as_completed(futures):
            rows.append(future.result())
    report = summarize(rows, stale_days=stale_days)
    report["owner"] = owner
    report["read_only"] = True
    report["auth_mode"] = "authenticated" if token else "unauthenticated_public_only"
    report["warnings"] = (
        []
        if token
        else [
            "No GH_TOKEN supplied: only public repositories are visible and the "
            "unauthenticated API rate limit is low. Use a read-only token with "
            "repository metadata and pull-request read access for a complete account inventory."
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
