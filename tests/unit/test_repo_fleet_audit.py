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
