from datetime import UTC, datetime, timedelta

from shadow313.tools.purpleteam.atomicchain import AtomicChain, EngagementAuthorization


def authorization(target="lab-host-01"):
    return EngagementAuthorization(
        engagement_id="ENG-TEST-001", approved_by="security-owner",
        targets=frozenset({target}), expires_at=datetime.now(UTC) + timedelta(minutes=10),
        authorization_ref="change-ticket-123",
    )


def test_missing_executor_is_not_reported_as_success():
    result = AtomicChain().run_atomic(
        "T1059.001-validation", "lab-host-01", authorization()
    )
    assert result["status"] == "not_configured"


def test_scope_is_enforced_before_executor_invocation():
    called = []
    chain = AtomicChain(executor=lambda *args: called.append(args) or {
        "status": "completed", "evidence_ids": ["evt-1"]
    })
    result = chain.run_atomic("T1059.001-validation", "out-of-scope", authorization())
    assert result["status"] == "rejected"
    assert called == []


def test_expired_authorization_is_rejected():
    expired = EngagementAuthorization(
        "ENG-OLD", "owner", frozenset({"lab-host-01"}),
        datetime.now(UTC) - timedelta(seconds=1), "ticket-old"
    )
    result = AtomicChain(executor=lambda *args: {}).run_atomic(
        "T1059.001-validation", "lab-host-01", expired
    )
    assert result["status"] == "rejected"


def test_executor_must_return_completion_and_evidence():
    chain = AtomicChain(executor=lambda *args: {
        "status": "completed", "evidence_ids": []
    })
    result = chain.run_atomic("T1059.001-validation", "lab-host-01", authorization())
    assert result["status"] == "failed"
    assert result["reason"] == "executor_returned_no_valid_evidence_ids"


def test_purple_validation_requires_observed_technique():
    chain = AtomicChain(
        executor=lambda *args: {
            "status": "completed", "evidence_ids": ["evt-42"], "executor_ref": "runner-1"
        },
        detection_query=lambda ids, target: {
            "detected_techniques": ["T1059.001"], "alert_ids": ["alert-7"],
            "detection_latency_seconds": 2.4,
        },
    )
    auth = authorization()
    execution = chain.run_atomic("T1059.001-validation", "lab-host-01", auth)
    result = chain.validate_detection(execution, "lab-host-01", auth)
    assert result["status"] == "detected"
    assert result["coverage_pass"] is True
    assert result["alert_ids"] == ["alert-7"]


def test_missing_detection_is_explicit_failure():
    chain = AtomicChain(
        executor=lambda *args: {"status": "completed", "evidence_ids": ["evt-9"]},
        detection_query=lambda ids, target: {"detected_techniques": [], "alert_ids": []},
    )
    auth = authorization()
    execution = chain.run_atomic("T1110-validation", "lab-host-01", auth)
    result = chain.validate_detection(execution, "lab-host-01", auth)
    assert result["status"] == "not_detected"
    assert result["coverage_pass"] is False
