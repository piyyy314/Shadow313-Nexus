from datetime import UTC, datetime, timedelta

import pytest

from shadow313.quantum_platform.binding import MLDSA65Signer, TemporalBinder
from shadow313.tools.purpleteam.atomicchain import AtomicChain, EngagementAuthorization
from shadow313.tools.purpleteam.evidence_ledger import (
    EvidenceLedger,
    pinned_313_bind_verifier,
)
from shadow313.tools.purpleteam.shiatoali_adapter import (
    ShiatoAliDetectionQuery,
    ShiatoAliEvidenceStore,
)
from shadow313.v4.shiatoali.service import EventInput


class MemoryEvidenceLedger:
    def __init__(self):
        self.records = []
        self.tickets = {}

    def append(self, **record):
        assert record["receipt_verifier"](record["bind_receipt"]) is True
        stored = {
            "status": "committed",
            "sequence": len(self.records) + 1,
            "evidence_id": record["evidence_id"],
        }
        self.records.append(record)
        return stored

    def issue_execution_ticket(self, **ticket):
        if ticket["execution_id"] in self.tickets:
            raise ValueError("duplicate execution ticket")
        self.tickets[ticket["execution_id"]] = {
            **ticket,
            "consumed": False,
        }
        return {"execution_id": ticket["execution_id"], "status": "issued"}

    def consume_execution_ticket(self, **expected):
        ticket = self.tickets.get(expected["execution_id"])
        if ticket is None or ticket["consumed"]:
            raise ValueError("ticket missing or consumed")
        for field in (
            "engagement_id",
            "target",
            "test_id",
            "technique_id",
            "authorization_ref",
            "executor_ref",
            "evidence_ids",
        ):
            if ticket[field] != expected[field]:
                raise ValueError("ticket context mismatch")
        ticket["consumed"] = True
        return {"execution_id": expected["execution_id"], "status": "consumed"}


def receipt_issuer(commitment):
    return {
        "bind_id": f"bind-{commitment['evidence_id']}",
        "payload": {"payload": commitment},
    }


def authorization(target="lab-host-01"):
    return EngagementAuthorization(
        engagement_id="ENG-TEST-001", approved_by="security-owner",
        targets=frozenset({target}), expires_at=datetime.now(UTC) + timedelta(minutes=10),
        authorization_ref="change-ticket-123",
    )


def authorized_chain(**kwargs):
    kwargs.setdefault("evidence_ledger", MemoryEvidenceLedger())
    kwargs.setdefault("bind_receipt_issuer", receipt_issuer)
    kwargs.setdefault("receipt_verifier", lambda _receipt: True)
    return AtomicChain(authorization_verifier=lambda _authorization: True, **kwargs)


def executor_result(**overrides):
    result = {
        "status": "completed",
        "evidence_ids": ["evt-1"],
        "evidence_records": [
            {
                "evidence_id": "evt-1",
                "evidence_type": "endpoint_event",
                "evidence": {"source": "authorized-test", "event": "observed"},
            }
        ],
        "executor_ref": "runner-1",
    }
    result.update(overrides)
    return result


def test_atomicchain_end_to_end_with_real_mldsa_and_shiatoali_evidence(tmp_path):
    pytest.importorskip("pqcrypto")
    signer = MLDSA65Signer()
    binder = TemporalBinder(signer=signer)
    ledger = EvidenceLedger(tmp_path / "private" / "evidence.sqlite3")
    store = ShiatoAliEvidenceStore(tmp_path / "shiatoali.sqlite3")

    def execute_authorized_test(spec, target, _authorization):
        event_id = "shiatoali-edr-event-001"
        ingested = store.ingest(
            EventInput(
                source="test-fixture-edr",
                host=target,
                event_type="process_creation",
                message="powershell.exe -EncodedCommand FIXTURE",
                event_id=event_id,
            )
        )
        assert ingested["status"] == "accepted"
        return {
            "status": "completed",
            "evidence_ids": [event_id],
            "evidence_records": [
                {
                    "evidence_id": event_id,
                    "evidence_type": "shiatoali_event",
                    "evidence": {
                        "event_id": event_id,
                        "source": "test-fixture-edr",
                        "test_id": spec.test_id,
                        "technique_id": spec.technique_id,
                    },
                }
            ],
            "executor_ref": "fixture-runner-1",
        }

    def issue_receipt(commitment):
        return binder.create(
            {
                "payload": commitment,
                "metadata": {"purpose": "atomicchain-evidence"},
                "prev_chain_hash": "0" * 128,
                "app_id": "shadow313-nexus-api",
                "app_version": "4.0.0",
            }
        ).to_dict()

    chain = AtomicChain(
        authorization_verifier=lambda _authorization: True,
        executor=execute_authorized_test,
        detection_query=ShiatoAliDetectionQuery(store),
        evidence_ledger=ledger,
        bind_receipt_issuer=issue_receipt,
        receipt_verifier=pinned_313_bind_verifier(signer.public_key),
    )
    auth = authorization()
    execution = chain.run_atomic("T1059.001-validation", "lab-host-01", auth)
    assert execution["status"] == "completed"

    detection = chain.validate_detection(execution, "lab-host-01", auth)
    assert detection["status"] == "detected"
    assert detection["detection_evidence"]["status"] == "committed"
    assert detection["alert_ids"] == [store.list_alerts()[0]["alert_id"]]

    verification = ledger.verify(
        receipt_verifier=pinned_313_bind_verifier(signer.public_key)
    )
    assert verification["valid"] is True
    assert verification["records_checked"] == 2


def test_missing_authorization_verifier_fails_closed():
    result = AtomicChain(executor=lambda *args: executor_result()).run_atomic(
        "T1059.001-validation", "lab-host-01", authorization()
    )
    assert result["status"] == "rejected"
    assert result["reason"] == "trusted_authorization_verifier_not_configured"


def test_rejected_authorization_never_invokes_executor():
    called = []
    chain = AtomicChain(
        authorization_verifier=lambda _authorization: False,
        executor=lambda *args: called.append(args) or executor_result(),
    )
    result = chain.run_atomic("T1059.001-validation", "lab-host-01", authorization())
    assert result["status"] == "rejected"
    assert result["reason"] == "engagement_authorization_not_verified"
    assert called == []


def test_missing_executor_is_not_reported_as_success():
    result = authorized_chain().run_atomic(
        "T1059.001-validation", "lab-host-01", authorization()
    )
    assert result["status"] == "not_configured"


def test_missing_durable_evidence_adapters_block_executor_invocation():
    calls = []
    chain = AtomicChain(
        authorization_verifier=lambda _authorization: True,
        executor=lambda *args: calls.append(args) or executor_result(),
    )
    result = chain.run_atomic("T1059.001-validation", "lab-host-01", authorization())
    assert result["status"] == "not_configured"
    assert result["reason"] == "durable_evidence_ledger_and_trusted_313_bind_adapters_required"
    assert calls == []


def test_execution_is_not_completed_until_evidence_is_committed():
    ledger = MemoryEvidenceLedger()
    chain = authorized_chain(executor=lambda *args: executor_result(), evidence_ledger=ledger)
    result = chain.run_atomic("T1059.001-validation", "lab-host-01", authorization())
    assert result["status"] == "completed"
    assert len(result["committed_evidence"]) == 1
    assert len(ledger.records) == 1
    committed = ledger.records[0]
    assert committed["evidence"]["target"] == "lab-host-01"
    assert committed["evidence"]["test_id"] == "T1059.001-validation"
    assert committed["evidence"]["technique_id"] == "T1059.001"
    assert committed["evidence"]["executor_ref"] == "runner-1"
    assert committed["evidence"]["authorization_ref"] == "change-ticket-123"
    assert committed["evidence"]["executor_evidence"]["source"] == "authorized-test"


def test_ledger_failure_prevents_execution_success():
    class BrokenLedger:
        def append(self, **_kwargs):
            raise OSError("ledger unavailable")

    chain = authorized_chain(
        executor=lambda *args: executor_result(),
        evidence_ledger=BrokenLedger(),
    )
    result = chain.run_atomic("T1059.001-validation", "lab-host-01", authorization())
    assert result["status"] == "incomplete"
    assert result["reason"] == "durable_signed_evidence_commit_failed"


def test_execution_ticket_issue_failure_prevents_completion():
    class BrokenTicketLedger(MemoryEvidenceLedger):
        def issue_execution_ticket(self, **_ticket):
            raise OSError("ticket database unavailable")

    chain = authorized_chain(
        executor=lambda *args: executor_result(),
        evidence_ledger=BrokenTicketLedger(),
    )
    result = chain.run_atomic("T1059.001-validation", "lab-host-01", authorization())
    assert result["status"] == "incomplete"
    assert result["reason"] == "durable_execution_ticket_issue_failed"


def test_scope_is_enforced_before_executor_invocation():
    called = []
    chain = authorized_chain(executor=lambda *args: called.append(args) or executor_result())
    result = chain.run_atomic("T1059.001-validation", "out-of-scope", authorization())
    assert result["status"] == "rejected"
    assert called == []


def test_expired_authorization_is_rejected():
    expired = EngagementAuthorization(
        "ENG-OLD", "owner", frozenset({"lab-host-01"}),
        datetime.now(UTC) - timedelta(seconds=1), "ticket-old"
    )
    result = authorized_chain(executor=lambda *args: {}).run_atomic(
        "T1059.001-validation", "lab-host-01", expired
    )
    assert result["status"] == "rejected"


def test_naive_or_malformed_authorization_is_rejected():
    naive = EngagementAuthorization(
        "ENG", "owner", frozenset({"lab-host-01"}), datetime.now(), "ticket"
    )
    assert not naive.permits("lab-host-01")
    assert not authorization().permits(" lab-host-01")
    assert not authorization().permits("")


def test_executor_must_return_completion_and_evidence():
    chain = authorized_chain(executor=lambda *args: executor_result(evidence_ids=[]))
    result = chain.run_atomic("T1059.001-validation", "lab-host-01", authorization())
    assert result["status"] == "failed"
    assert result["reason"] == "executor_returned_no_valid_evidence_ids"


def test_executor_run_reference_is_required():
    chain = authorized_chain(executor=lambda *args: executor_result(executor_ref=" "))
    result = chain.run_atomic("T1059.001-validation", "lab-host-01", authorization())
    assert result["status"] == "failed"
    assert result["reason"] == "executor_run_reference_required"


def test_purple_validation_requires_observed_technique_and_alert_evidence():
    chain = authorized_chain(
        executor=lambda *args: executor_result(),
        detection_query=lambda ids, target: {
            "detected_techniques": ["T1059.001"], "alert_ids": ["alert-7"],
            "detection_latency_seconds": 2.4,
            "source": "test-siem",
            "event_source_labels": ["test-fixture-siem"],
        },
    )
    auth = authorization()
    execution = chain.run_atomic("T1059.001-validation", "lab-host-01", auth)
    result = chain.validate_detection(execution, "lab-host-01", auth)
    assert result["status"] == "detected"
    assert result["coverage_pass"] is True
    assert result["alert_ids"] == ["alert-7"]
    detection_record = chain.evidence_ledger.records[-1]["evidence"]
    assert detection_record["target"] == "lab-host-01"
    assert detection_record["authorization_ref"] == "change-ticket-123"
    assert detection_record["test_id"] == "T1059.001-validation"
    assert detection_record["executor_ref"] == "runner-1"
    assert chain.validate_detection(execution, "lab-host-01", auth)["status"] == "rejected"


def test_detection_evidence_commit_failure_prevents_detection_outcome():
    class DetectionCommitFailureLedger(MemoryEvidenceLedger):
        def append(self, **record):
            if record["evidence_type"] == "purple_team_detection_result":
                raise OSError("detection evidence store unavailable")
            return super().append(**record)

    chain = authorized_chain(
        executor=lambda *args: executor_result(),
        detection_query=lambda ids, target: {
            "detected_techniques": ["T1059.001"],
            "alert_ids": ["alert-7"],
            "source": "test-siem",
            "event_source_labels": ["test-fixture-siem"],
        },
        evidence_ledger=DetectionCommitFailureLedger(),
    )
    auth = authorization()
    execution = chain.run_atomic("T1059.001-validation", "lab-host-01", auth)
    result = chain.validate_detection(execution, "lab-host-01", auth)
    assert result["status"] == "incomplete"
    assert result["reason"] == "signed_detection_evidence_commit_failed"


def test_forged_execution_dictionary_is_rejected():
    chain = authorized_chain(
        detection_query=lambda ids, target: {
            "detected_techniques": ["T1059.001"], "alert_ids": ["alert-7"]
        }
    )
    auth = authorization()
    forged = {
        "tool": "atomicchain", "status": "completed", "test_id": "T1059.001-validation",
        "technique_id": "T1059.001", "target": "lab-host-01",
        "engagement_id": auth.engagement_id, "evidence_ids": ["attacker-invented"],
        "executor_ref": "fabricated",
    }
    result = chain.validate_detection(forged, "lab-host-01", auth)
    assert result["status"] == "rejected"
    assert result["reason"] == "execution_not_issued_by_this_coordinator"


def test_missing_alert_evidence_cannot_be_a_detection_pass():
    chain = authorized_chain(
        executor=lambda *args: executor_result(),
        detection_query=lambda ids, target: {
            "detected_techniques": ["T1059.001"],
            "source": "test-siem",
            "event_source_labels": ["test-fixture-siem"],
        },
    )
    auth = authorization()
    execution = chain.run_atomic("T1059.001-validation", "lab-host-01", auth)
    result = chain.validate_detection(execution, "lab-host-01", auth)
    assert result["status"] == "failed"
    assert result.get("coverage_pass") is not True


def test_missing_detection_is_explicit_failure():
    chain = authorized_chain(
        executor=lambda *args: executor_result(),
        detection_query=lambda ids, target: {
            "detected_techniques": [],
            "alert_ids": [],
            "source": "test-siem",
            "event_source_labels": ["test-fixture-siem"],
        },
    )
    auth = authorization()
    execution = chain.run_atomic("T1110-validation", "lab-host-01", auth)
    result = chain.validate_detection(execution, "lab-host-01", auth)
    assert result["status"] == "not_detected"
    assert result["coverage_pass"] is False


def test_chain_stops_when_telemetry_is_unavailable():
    chain = authorized_chain(executor=lambda *args: executor_result())
    result = chain.chain_tests(
        ["T1059.001-validation", "T1110-validation"], "lab-host-01", authorization()
    )
    assert result["status"] == "incomplete"
    assert len(result["executions"]) == 1
    assert result["validations"][0]["status"] == "not_configured"
