# Ruff's S101 rule is intentionally disabled for pytest assertions.
# ruff: noqa: S101
from __future__ import annotations

import json

from fastapi.testclient import TestClient

from shadow313.v4.shiatoali.root_cause import analyze_case_root_cause


def event(event_id, timestamp, **extra):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "host": extra.pop("host", "endpoint-01"),
        "event_type": extra.pop("event_type", "process_creation"),
        "severity": extra.pop("severity", "low"),
        **extra,
    }


def test_empty_case_returns_insufficient_evidence():
    result = analyze_case_root_cause([], [])

    assert result["status"] == "insufficient_evidence"
    assert result["candidate_count"] == 0
    assert result["leading_candidate"] is None


def test_single_event_never_claims_root_cause():
    result = analyze_case_root_cause(
        [event("evt-1", "2026-12-22T10:00:00Z", severity="critical")],
        [],
    )

    assert result["status"] == "insufficient_evidence"
    assert result["leading_candidate"] is None
    assert result["candidates"][0]["causal_status"] == "unproven_candidate"


def test_candidate_ranking_is_explainable_and_alert_linked():
    events = [
        event("evt-early", "2026-12-22T10:00:00Z", severity="medium"),
        event("evt-later", "2026-12-22T10:03:00Z", severity="high"),
    ]
    alerts = [
        {
            "event_id": "evt-later",
            "alert_id": "alert-1",
            "technique": "T1059.001",
        }
    ]

    result = analyze_case_root_cause(events, alerts)

    assert result["status"] == "requires_analyst_review"
    assert result["leading_candidate"]["event_id"] == "evt-later"
    assert result["leading_candidate"]["score_semantics"].startswith("heuristic")
    assert result["leading_candidate"]["attack_techniques"] == ["T1059.001"]
    assert result["leading_candidate"]["ranking_score"] == 25


def test_weak_temporal_only_signals_do_not_create_leading_candidate():
    result = analyze_case_root_cause(
        [
            event("evt-1", "2026-12-22T10:00:00Z", severity="low"),
            event("evt-2", "2026-12-22T10:05:00Z", severity="low"),
        ],
        [],
    )

    assert result["status"] == "insufficient_evidence"
    assert result["leading_candidate"] is None


def test_shared_host_relationship_is_not_causal_proof():
    result = analyze_case_root_cause(
        [
            event("evt-1", "2026-12-22T10:00:00Z", host="host-a"),
            event("evt-2", "2026-12-22T10:05:00Z", host="HOST-A"),
        ],
        [],
    )

    assert result["relationships"][0]["relationship"] == "shared_host"
    assert result["relationships"][0]["causal_claim"] is False


def test_relationship_outside_window_is_omitted():
    result = analyze_case_root_cause(
        [
            event("evt-1", "2026-12-20T10:00:00Z", host="host-a"),
            event("evt-2", "2026-12-22T10:00:00Z", host="host-a"),
        ],
        [],
    )

    assert result["relationships"] == []


def test_duplicate_event_ids_are_rejected():
    duplicate = event("same", "2026-12-22T10:00:00Z")
    try:
        analyze_case_root_cause([duplicate, duplicate], [])
    except ValueError as exc:
        assert "duplicate event_id" in str(exc)
    else:
        raise AssertionError("duplicate event IDs must be rejected")


def test_invalid_timestamp_is_rejected():
    try:
        analyze_case_root_cause(
            [event("evt-1", "not-a-timestamp")],
            [],
        )
    except ValueError as exc:
        assert "ISO-8601" in str(exc)
    else:
        raise AssertionError("invalid timestamps must be rejected")


def test_event_limit_and_window_bounds_are_enforced():
    try:
        analyze_case_root_cause(
            [event(f"evt-{index}", "2026-12-22T10:00:00Z") for index in range(1001)],
            [],
        )
    except ValueError as exc:
        assert "analysis limit" in str(exc)
    else:
        raise AssertionError("event limit must be enforced")

    try:
        analyze_case_root_cause([], [], correlation_window_hours=0)
    except ValueError as exc:
        assert "between 1 and 168" in str(exc)
    else:
        raise AssertionError("invalid correlation window must be rejected")


def test_case_root_cause_api_is_authenticated_and_uses_case_linked_events(tmp_path, monkeypatch):
    from shadow313.api.server import create_app
    from shadow313.v4.shiatoali.service import EventInput, ShiatoAliStore

    database = tmp_path / "rca-api.sqlite3"
    monkeypatch.setenv("SHIAATOALI_DB_PATH", str(database))
    store = ShiatoAliStore(database)
    first = store.ingest(
        EventInput(
            source="windows",
            host="endpoint-01",
            event_type="process_creation",
            message="service started",
            timestamp="2026-12-22T10:00:00+00:00",
            event_id="rca-event-1",
        )
    )
    second = store.ingest(
        EventInput(
            source="windows",
            host="endpoint-01",
            event_type="process_creation",
            message="powershell.exe -EncodedCommand AAAA",
            severity="high",
            timestamp="2026-12-22T10:03:00+00:00",
            event_id="rca-event-2",
        )
    )
    alert_id = second["alerts_created"][0]["alert_id"]
    case = store.create_case(
        title="RCA API test",
        alert_id=alert_id,
        created_by="test-analyst",
    )
    # The earlier event is deliberately not linked to this case.
    assert first["status"] == "accepted"

    client = TestClient(create_app(api_key="rca-test-key"))
    denied = client.get(f"/api/shiatoali/cases/{case['case_id']}/root-cause")
    assert denied.status_code == 401

    response = client.get(
        f"/api/shiatoali/cases/{case['case_id']}/root-cause",
        headers={"x-api-key": "rca-test-key"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["case_id"] == case["case_id"]
    assert body["assessment"]["candidate_count"] == 1
    assert body["assessment"]["status"] == "insufficient_evidence"
    assert body["assessment"]["candidates"][0]["event_id"] == "rca-event-2"

    missing = client.get(
        "/api/shiatoali/cases/not-a-case/root-cause",
        headers={"x-api-key": "rca-test-key"},
    )
    assert missing.status_code == 404


def test_root_cause_review_is_authenticated_case_scoped_and_audited(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from shadow313.api.server import create_app
    from shadow313.v4.shiatoali.service import EventInput, ShiatoAliStore

    database = tmp_path / "rca-review.sqlite3"
    monkeypatch.setenv("SHIAATOALI_DB_PATH", str(database))
    store = ShiatoAliStore(database)
    ingested = store.ingest(
        EventInput(
            source="windows",
            host="endpoint-review",
            event_type="process_creation",
            message="powershell.exe -EncodedCommand AAAA",
            severity="high",
            timestamp="2026-12-22T10:03:00+00:00",
            event_id="review-event-1",
        )
    )
    case = store.create_case(
        title="RCA review audit test",
        alert_id=ingested["alerts_created"][0]["alert_id"],
        created_by="test-analyst",
    )

    client = TestClient(create_app(api_key="rca-review-key"))
    endpoint = f"/api/shiatoali/cases/{case['case_id']}/root-cause/review"
    payload = {
        "candidate_event_id": "review-event-1",
        "decision": "request_more_evidence",
        "rationale": "Need endpoint process lineage before accepting attribution; " "password=DoNotStoreThis",
    }

    denied = client.post(endpoint, json=payload)
    assert denied.status_code == 401

    response = client.post(
        endpoint,
        headers={"x-api-key": "rca-review-key"},
        json=payload,
    )
    assert response.status_code == 200, response.text
    assert response.json()["audit_status"] == "recorded"
    assert response.json()["decision"] == "request_more_evidence"

    audited_case = store.get_case(case["case_id"])
    review = next(
        item for item in audited_case["activity"] if item["action"] == "root_cause_review"
    )
    details = json.loads(review["details"])
    assert details["candidate_event_id"] == "review-event-1"
    assert details["decision"] == "request_more_evidence"
    assert "DoNotStoreThis" not in details["rationale"]
    assert "password=[REDACTED]" in details["rationale"]

    invalid = client.post(
        endpoint,
        headers={"x-api-key": "rca-review-key"},
        json={**payload, "candidate_event_id": "event-from-another-case"},
    )
    assert invalid.status_code == 422
    assert "not linked to this case" in invalid.json()["detail"]
