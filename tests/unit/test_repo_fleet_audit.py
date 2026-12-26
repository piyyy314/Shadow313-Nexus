from datetime import datetime, timezone

from scripts.repo_fleet_audit import summarize


def test_summarize_counts_forks_archived_and_open_prs():
    now = datetime(2026, 12, 21, tzinfo=timezone.utc)
    repos = [
        {
            "full_name": "owner/project-a",
            "fork": True,
            "archived": False,
            "pull_requests": [
                {"number": 1, "updated_at": "2026-11-01T00:00:00Z"},
                {"number": 2, "updated_at": "2026-12-20T00:00:00Z"},
            ],
        },
        {
            "full_name": "owner/project-b",
            "fork": False,
            "archived": True,
            "pull_requests": [],
        },
    ]

    report = summarize(repos, stale_days=30, now=now)

    assert report["repository_count"] == 2
    assert report["fork_count"] == 1
    assert report["archived_count"] == 1
    assert report["repositories_with_open_prs"] == 1
    assert report["open_pr_count"] == 2
    assert report["stale_open_pr_count"] == 1
    assert repos[0]["pull_requests"][0]["stale"] is True
    assert repos[0]["pull_requests"][1]["stale"] is False


def test_invalid_update_timestamp_is_not_marked_stale():
    now = datetime(2026, 12, 21, tzinfo=timezone.utc)
    repos = [{
        "full_name": "owner/project",
        "fork": False,
        "archived": False,
        "pull_requests": [{"number": 3, "updated_at": "not-a-date"}],
    }]

    report = summarize(repos, stale_days=7, now=now)

    assert report["open_pr_count"] == 1
    assert report["stale_open_pr_count"] == 0
    assert repos[0]["pull_requests"][0]["stale"] is False
    assert repos[0]["pull_requests"][0]["days_since_update"] is None


def test_api_client_rejects_absolute_urls_before_sending_token(monkeypatch):
    from scripts import repo_fleet_audit as audit

    client = audit.GitHubClient(token="never-log-this-token")

    def unexpected_request(*args, **kwargs):
        raise AssertionError("network access must not occur for an external URL")

    monkeypatch.setattr(audit.urllib.request, "urlopen", unexpected_request)

    import pytest

    with pytest.raises(audit.GitHubApiError, match="non-relative"):
        client.get_json("https://attacker.example/collect")
    with pytest.raises(audit.GitHubApiError, match="non-relative"):
        client.get_json("//attacker.example/collect")


def test_authenticated_inventory_does_not_fall_back_to_public_endpoint():
    from scripts.repo_fleet_audit import GitHubApiError, GitHubClient

    client = GitHubClient(token="read-only-token")
    calls = []

    def fail_authenticated(path):
        calls.append(path)
        raise GitHubApiError("permission denied")

    client.paginate = fail_authenticated

    import pytest

    with pytest.raises(GitHubApiError, match="permission denied"):
        client.list_owned_repositories("owner")
    assert calls == ["/user/repos?affiliation=owner,collaborator,organization_member&sort=updated"]


def test_authenticated_inventory_includes_collaborator_repositories():
    from scripts.repo_fleet_audit import GitHubClient

    client = GitHubClient(token="read-only-token")
    calls = []
    visible = [
        {"full_name": "owner/owned", "owner": {"login": "owner"}},
        {"full_name": "owner/collaborated", "owner": {"login": "owner"}},
        {"full_name": "other/unrelated", "owner": {"login": "other"}},
    ]

    def fake_paginate(path):
        calls.append(path)
        return visible

    client.paginate = fake_paginate
    repositories = client.list_owned_repositories("owner")

    assert calls == [
        "/user/repos?affiliation=owner,collaborator,organization_member&sort=updated"
    ]
    assert [repo["full_name"] for repo in repositories] == [
        "owner/owned",
        "owner/collaborated",
    ]


def test_token_scoped_inventory_is_never_claimed_complete(monkeypatch):
    from scripts import repo_fleet_audit as audit

    class FakeClient:
        def __init__(self, token=None):
            assert token == "read-only-token"

        def list_owned_repositories(self, owner):
            return []

    monkeypatch.setattr(audit, "GitHubClient", FakeClient)

    report = audit.build_report("owner", "read-only-token")

    assert report["auth_mode"] == "token_scoped"
    assert report["inventory_scope"] == "repositories_visible_to_supplied_token"
    assert report["inventory_complete"] is False
    assert any("cannot be independently verified" in warning for warning in report["warnings"])


def test_inventory_api_failure_returns_explicit_incomplete_report(monkeypatch):
    from scripts import repo_fleet_audit as audit

    class FailingClient:
        def __init__(self, token=None):
            pass

        def list_owned_repositories(self, owner):
            raise audit.GitHubApiError("permission denied")

    monkeypatch.setattr(audit, "GitHubClient", FailingClient)

    report = audit.build_report("owner", "read-only-token")

    assert report["repository_count"] == 0
    assert report["error_count"] == 1
    assert report["inventory_complete"] is False
    assert "inventory_error" in report
    assert report["warnings"]


def test_redirect_handler_refuses_all_redirects():
    from scripts.repo_fleet_audit import _NoRedirect

    handler = _NoRedirect()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://attacker.example/steal") is None


def test_primary_rate_limit_waits_for_exact_reset_window(monkeypatch):
    import io
    import json
    import urllib.error
    from scripts import repo_fleet_audit as audit

    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1): return json.dumps({"ok": True}).encode()

    error = urllib.error.HTTPError(
        "https://api.github.com/test",
        403,
        "rate limited",
        {
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": "1300",
        },
        io.BytesIO(b""),
    )
    calls = []
    sleeps = []

    def open_request(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise error
        return Response()

    client = audit.GitHubClient(retries=1)
    monkeypatch.setattr(client._opener, "open", open_request)
    monkeypatch.setattr(audit.time, "time", lambda: 1000)
    monkeypatch.setattr(audit.time, "sleep", sleeps.append)

    assert client.get_json("/test") == {"ok": True}
    assert sleeps == [301]


def test_secondary_rate_limit_without_retry_after_waits_sixty_seconds(monkeypatch):
    import io
    import json
    import urllib.error
    from scripts import repo_fleet_audit as audit

    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1): return json.dumps({"ok": True}).encode()

    error = urllib.error.HTTPError(
        "https://api.github.com/test",
        403,
        "secondary rate limit",
        {"X-RateLimit-Remaining": "4999"},
        io.BytesIO(b"You have exceeded a secondary rate limit."),
    )
    calls = []
    sleeps = []

    def open_request(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise error
        return Response()

    client = audit.GitHubClient(retries=1)
    monkeypatch.setattr(client._opener, "open", open_request)
    monkeypatch.setattr(audit.time, "sleep", sleeps.append)

    assert client.get_json("/test") == {"ok": True}
    assert sleeps == [60]


def test_transient_503_retries_with_bounded_backoff(monkeypatch):
    import io
    import json
    import urllib.error
    from scripts import repo_fleet_audit as audit

    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1): return json.dumps({"ok": True}).encode()

    error = urllib.error.HTTPError(
        "https://api.github.com/test", 503, "upstream unavailable", {}, io.BytesIO(b"")
    )
    calls = []
    sleeps = []

    def open_request(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise error
        return Response()

    client = audit.GitHubClient(retries=1)
    monkeypatch.setattr(client._opener, "open", open_request)
    monkeypatch.setattr(audit.time, "sleep", sleeps.append)

    assert client.get_json("/test") == {"ok": True}
    assert sleeps == [1]


def test_http_error_body_read_is_bounded(monkeypatch):
    import io
    import urllib.error
    from scripts.repo_fleet_audit import GitHubApiError, GitHubClient

    class BoundedBody(io.BytesIO):
        requested = None
        def read(self, size=-1):
            self.requested = size
            return super().read(size)

    body = BoundedBody(b"x" * 5000)
    error = urllib.error.HTTPError(
        "https://api.github.com/test", 400, "Bad Request",
        {"X-GitHub-Api-Version": "2022-11-28"}, body,
    )
    client = GitHubClient()
    monkeypatch.setattr(client._opener, "open", lambda *a, **k: (_ for _ in ()).throw(error))

    import pytest
    with pytest.raises(GitHubApiError):
        client.get_json("/test")
    assert body.requested == 1001


def test_malformed_json_is_reported_as_github_api_error(monkeypatch):
    from scripts import repo_fleet_audit as audit
    import pytest

    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1): return b"not-json"

    client = audit.GitHubClient()
    monkeypatch.setattr(client._opener, "open", lambda *a, **k: Response())
    with pytest.raises(audit.GitHubApiError, match="malformed JSON"):
        client.get_json("/test")


def test_response_size_limit_is_enforced(monkeypatch):
    from scripts import repo_fleet_audit as audit
    import pytest

    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1):
            assert size == audit.MAX_RESPONSE_BYTES + 1
            return b"x" * size

    client = audit.GitHubClient()
    monkeypatch.setattr(client._opener, "open", lambda *a, **k: Response())
    with pytest.raises(audit.GitHubApiError, match="exceeded"):
        client.get_json("/test")


def test_pagination_limit_fails_closed(monkeypatch):
    from scripts import repo_fleet_audit as audit
    import pytest

    client = audit.GitHubClient()
    calls = []
    def full_page(path):
        calls.append(path)
        return [{}] * 100
    monkeypatch.setattr(client, "get_json", full_page)
    monkeypatch.setattr(audit, "MAX_PAGES", 2)
    with pytest.raises(audit.GitHubApiError, match="safety limit"):
        client.paginate("/repos/owner/repo/pulls")
    assert len(calls) == 2


def test_worker_pool_never_exceeds_requested_concurrency(monkeypatch):
    import threading
    import time
    from scripts import repo_fleet_audit as audit

    class FakeClient:
        def __init__(self, token=None):
            pass

        def list_owned_repositories(self, owner):
            return [{"full_name": f"owner/repo-{index}"} for index in range(8)]

    lock = threading.Lock()
    active = 0
    peak = 0

    def fake_scan(client, metadata, include_branches):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.02)
        with lock:
            active -= 1
        return {"full_name": metadata["full_name"], "pull_requests": []}

    monkeypatch.setattr(audit, "GitHubClient", FakeClient)
    monkeypatch.setattr(audit, "scan_repository", fake_scan)

    report = audit.build_report("owner", None, workers=3)

    assert report["repository_count"] == 8
    assert 1 < peak <= 3


def test_worker_count_is_clamped_to_safety_limit(monkeypatch):
    from scripts import repo_fleet_audit as audit

    observed = {}
    class FakePool:
        def __init__(self, max_workers): observed["workers"] = max_workers
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def submit(self, fn, *args):
            class Done:
                def result(self): return {"full_name": "owner/repo", "pull_requests": []}
            return Done()
    class FakeClient:
        def __init__(self, token=None): pass
        def list_owned_repositories(self, owner): return [{"full_name": "owner/repo"}]
    monkeypatch.setattr(audit, "GitHubClient", FakeClient)
    monkeypatch.setattr(audit.concurrent.futures, "ThreadPoolExecutor", FakePool)
    monkeypatch.setattr(audit.concurrent.futures, "as_completed", lambda futures: futures)
    audit.build_report("owner", None, workers=10_000)
    assert observed["workers"] == audit.MAX_WORKERS
