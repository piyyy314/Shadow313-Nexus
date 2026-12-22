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
    assert calls == ["/user/repos?affiliation=owner&sort=updated"]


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
