import hashlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from shadow313.quantum_platform.binding import MLDSA65Signer, TemporalBinder
from shadow313.tools.purpleteam.evidence_ledger import (
    EvidenceLedger,
    EvidenceLedgerError,
    pinned_313_bind_verifier,
)


def commitment(
    engagement_id="ENG-001",
    execution_id="EXEC-001",
    evidence_id="EVT-001",
    evidence_type="endpoint_event",
    evidence=None,
):
    evidence = evidence or {"technique_id": "T1059.001", "source": "lab-siem"}
    evidence_json = json.dumps(
        evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return {
        "engagement_id": engagement_id,
        "execution_id": execution_id,
        "evidence_id": evidence_id,
        "evidence_type": evidence_type,
        "evidence_sha3_256": hashlib.sha3_256(evidence_json.encode("utf-8")).hexdigest(),
    }


def receipt(
    bind_id="313-BIND-abc123",
    engagement_id="ENG-001",
    execution_id="EXEC-001",
    evidence_id="EVT-001",
    evidence_type="endpoint_event",
    evidence=None,
):
    return {
        "bind_id": bind_id,
        "signature_algorithm": "ML-DSA-65",
        "signature": "test-signature",
        "public_key": "test-public-key",
        "payload": {"payload": commitment(
            engagement_id, execution_id, evidence_id, evidence_type, evidence
        )},
    }


def trusted(_receipt):
    return True


def append_one(ledger, **overrides):
    values = {
        "engagement_id": "ENG-001",
        "execution_id": "EXEC-001",
        "evidence_id": "EVT-001",
        "evidence_type": "endpoint_event",
        "evidence": {"technique_id": "T1059.001", "source": "lab-siem"},
        "receipt_verifier": trusted,
    }
    values.update(overrides)
    values.setdefault(
        "bind_receipt",
        receipt(
            engagement_id=values["engagement_id"],
            execution_id=values["execution_id"],
            evidence_id=values["evidence_id"],
            evidence_type=values["evidence_type"],
            evidence=values["evidence"],
        ),
    )
    return ledger.append(**values)


def execution_evidence():
    return {
        "authorization_ref": "change-ticket-123",
        "target": "lab-host-01",
        "test_id": "T1059.001-validation",
        "technique_id": "T1059.001",
        "executor_ref": "runner-1",
        "executor_evidence": {"source": "lab-siem"},
    }


def test_append_and_verify_receipt_linked_chain(tmp_path):
    ledger = EvidenceLedger(tmp_path / "private" / "evidence.sqlite3")
    first = append_one(ledger)
    second = append_one(
        ledger,
        execution_id="EXEC-002",
        evidence_id="EVT-002",
    )

    result = ledger.verify(receipt_verifier=trusted)

    assert first["sequence"] == 1
    assert second["sequence"] == 2
    assert second["previous_hash"] == first["record_hash"]
    assert result["valid"] is True
    assert result["records_checked"] == 2


def test_append_fails_closed_without_receipt_verifier(tmp_path):
    ledger = EvidenceLedger(tmp_path / "evidence.sqlite3")
    with pytest.raises(EvidenceLedgerError, match="verifier is required"):
        append_one(ledger, receipt_verifier=None)


def test_append_rejects_untrusted_receipt(tmp_path):
    ledger = EvidenceLedger(tmp_path / "evidence.sqlite3")
    with pytest.raises(EvidenceLedgerError, match="not trusted"):
        append_one(ledger, receipt_verifier=lambda _receipt: False)


def test_append_rejects_receipt_verifier_exception(tmp_path):
    ledger = EvidenceLedger(tmp_path / "evidence.sqlite3")

    def broken(_receipt):
        raise RuntimeError("private verifier detail")

    with pytest.raises(EvidenceLedgerError, match="verification failed"):
        append_one(ledger, receipt_verifier=broken)


def test_receipt_must_commit_to_exact_evidence(tmp_path):
    ledger = EvidenceLedger(tmp_path / "evidence.sqlite3")
    mismatched = receipt(evidence_id="EVT-OTHER")
    with pytest.raises(EvidenceLedgerError, match="does not commit"):
        append_one(ledger, bind_receipt=mismatched)


def test_receipt_must_commit_to_exact_evidence_digest(tmp_path):
    ledger = EvidenceLedger(tmp_path / "evidence.sqlite3")
    wrong_evidence = {"technique_id": "T1059.001", "source": "different-source"}
    with pytest.raises(EvidenceLedgerError, match="does not commit"):
        append_one(ledger, bind_receipt=receipt(evidence=wrong_evidence))


def test_duplicate_evidence_is_rejected(tmp_path):
    ledger = EvidenceLedger(tmp_path / "evidence.sqlite3")
    append_one(ledger)
    with pytest.raises(EvidenceLedgerError, match="conflicts"):
        append_one(ledger)


def test_database_rows_cannot_be_updated_or_deleted(tmp_path):
    path = tmp_path / "evidence.sqlite3"
    ledger = EvidenceLedger(path)
    append_one(ledger)
    connection = sqlite3.connect(path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE purple_evidence SET evidence_id = 'forged' WHERE sequence = 1"
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute("DELETE FROM purple_evidence WHERE sequence = 1")
    finally:
        connection.close()


def test_verification_fails_when_receipt_is_no_longer_trusted(tmp_path):
    ledger = EvidenceLedger(tmp_path / "evidence.sqlite3")
    append_one(ledger)
    result = ledger.verify(receipt_verifier=lambda _receipt: False)

    assert result["valid"] is False
    assert result["invalid_sequences"] == [1]


def test_duplicate_and_malformed_inputs_are_rejected(tmp_path):
    ledger = EvidenceLedger(tmp_path / "evidence.sqlite3")
    with pytest.raises(EvidenceLedgerError, match="execution_id"):
        append_one(ledger, execution_id=" ")
    with pytest.raises(EvidenceLedgerError, match="evidence must be"):
        append_one(ledger, evidence=["not", "an", "object"])



def test_pinned_verifier_uses_temporal_binder_trust_pin(monkeypatch):
    from shadow313.quantum_platform.binding import TemporalBinder

    calls = []
    monkeypatch.setattr(
        TemporalBinder,
        "verify",
        lambda value, *, trusted_public_key: calls.append(
            (value, trusted_public_key)
        ) or True,
    )
    verifier = pinned_313_bind_verifier(b"pinned-public-key")
    candidate = receipt()

    assert verifier(candidate) is True
    assert calls == [(candidate, b"pinned-public-key")]


def test_pinned_verifier_rejects_missing_trust_anchor():
    with pytest.raises(EvidenceLedgerError, match="pinned 313-BIND public key"):
        pinned_313_bind_verifier(b"")



def test_hash_chain_detects_modified_record_after_trigger_bypass(tmp_path):
    path = tmp_path / "evidence.sqlite3"
    ledger = EvidenceLedger(path)
    append_one(ledger)
    connection = sqlite3.connect(path)
    try:
        connection.execute("DROP TRIGGER purple_evidence_no_update")
        connection.execute(
            "UPDATE purple_evidence SET record_hash = ? WHERE sequence = 1",
            ("f" * 128,),
        )
        connection.commit()
    finally:
        connection.close()

    result = ledger.verify(receipt_verifier=trusted)

    assert result["valid"] is False
    assert result["invalid_sequences"] == [1]


def test_execution_ticket_is_durable_single_use_and_context_bound(tmp_path):
    path = tmp_path / "execution.sqlite3"
    first_worker = EvidenceLedger(path)
    second_worker = EvidenceLedger(path)
    expires_at = datetime.now(UTC) + timedelta(minutes=5)
    append_one(
        first_worker,
        engagement_id="ENG-1",
        execution_id="EXEC-DURABLE-1",
        evidence_id="evt-1",
        evidence=execution_evidence(),
    )
    append_one(
        first_worker,
        engagement_id="ENG-1",
        execution_id="EXEC-DURABLE-1",
        evidence_id="evt-2",
        evidence=execution_evidence(),
    )
    issued = first_worker.issue_execution_ticket(
        execution_id="EXEC-DURABLE-1",
        engagement_id="ENG-1",
        target="lab-host-01",
        test_id="T1059.001-validation",
        technique_id="T1059.001",
        authorization_ref="change-ticket-123",
        executor_ref="runner-1",
        evidence_ids=["evt-1", "evt-2"],
        expires_at=expires_at,
    )
    assert issued["status"] == "issued"

    consumed = second_worker.consume_execution_ticket(
        execution_id="EXEC-DURABLE-1",
        engagement_id="ENG-1",
        target="lab-host-01",
        test_id="T1059.001-validation",
        technique_id="T1059.001",
        authorization_ref="change-ticket-123",
        executor_ref="runner-1",
        evidence_ids=["evt-1", "evt-2"],
    )
    assert consumed["status"] == "consumed"

    with pytest.raises(EvidenceLedgerError, match="already consumed"):
        first_worker.consume_execution_ticket(
            execution_id="EXEC-DURABLE-1",
            engagement_id="ENG-1",
            target="lab-host-01",
            test_id="T1059.001-validation",
            technique_id="T1059.001",
            authorization_ref="change-ticket-123",
            executor_ref="runner-1",
            evidence_ids=["evt-1", "evt-2"],
        )


def test_concurrent_workers_cannot_consume_ticket_twice(tmp_path):
    path = tmp_path / "concurrent-execution.sqlite3"
    issuer = EvidenceLedger(path)
    workers = [EvidenceLedger(path), EvidenceLedger(path)]
    append_one(
        issuer,
        engagement_id="ENG-1",
        execution_id="EXEC-CONCURRENT-1",
        evidence_id="evt-1",
        evidence=execution_evidence(),
    )
    issuer.issue_execution_ticket(
        execution_id="EXEC-CONCURRENT-1",
        engagement_id="ENG-1",
        target="lab-host-01",
        test_id="T1059.001-validation",
        technique_id="T1059.001",
        authorization_ref="change-ticket-123",
        executor_ref="runner-1",
        evidence_ids=["evt-1"],
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )

    def consume(ledger):
        try:
            ledger.consume_execution_ticket(
                execution_id="EXEC-CONCURRENT-1",
                engagement_id="ENG-1",
                target="lab-host-01",
                test_id="T1059.001-validation",
                technique_id="T1059.001",
                authorization_ref="change-ticket-123",
                executor_ref="runner-1",
                evidence_ids=["evt-1"],
            )
            return True
        except EvidenceLedgerError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(consume, workers))

    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 1


def test_execution_ticket_rejects_context_mismatch(tmp_path):
    ledger = EvidenceLedger(tmp_path / "execution.sqlite3")
    append_one(
        ledger,
        engagement_id="ENG-1",
        execution_id="EXEC-DURABLE-2",
        evidence_id="evt-1",
        evidence=execution_evidence(),
    )
    ledger.issue_execution_ticket(
        execution_id="EXEC-DURABLE-2",
        engagement_id="ENG-1",
        target="lab-host-01",
        test_id="T1059.001-validation",
        technique_id="T1059.001",
        authorization_ref="change-ticket-123",
        executor_ref="runner-1",
        evidence_ids=["evt-1"],
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    with pytest.raises(EvidenceLedgerError, match="mismatched"):
        ledger.consume_execution_ticket(
            execution_id="EXEC-DURABLE-2",
            engagement_id="ENG-1",
            target="out-of-scope-host",
            test_id="T1059.001-validation",
            technique_id="T1059.001",
            authorization_ref="change-ticket-123",
            executor_ref="runner-1",
            evidence_ids=["evt-1"],
        )


def test_execution_ticket_rejects_expired_authorization(tmp_path):
    ledger = EvidenceLedger(tmp_path / "execution.sqlite3")
    append_one(
        ledger,
        engagement_id="ENG-1",
        execution_id="EXEC-DURABLE-3",
        evidence_id="evt-1",
        evidence=execution_evidence(),
    )
    ledger.issue_execution_ticket(
        execution_id="EXEC-DURABLE-3",
        engagement_id="ENG-1",
        target="lab-host-01",
        test_id="T1059.001-validation",
        technique_id="T1059.001",
        authorization_ref="change-ticket-123",
        executor_ref="runner-1",
        evidence_ids=["evt-1"],
        expires_at=datetime.now(UTC) + timedelta(seconds=1),
    )
    with pytest.raises(EvidenceLedgerError, match="expired"):
        ledger.consume_execution_ticket(
            execution_id="EXEC-DURABLE-3",
            engagement_id="ENG-1",
            target="lab-host-01",
            test_id="T1059.001-validation",
            technique_id="T1059.001",
            authorization_ref="change-ticket-123",
            executor_ref="runner-1",
            evidence_ids=["evt-1"],
            now=datetime.now(UTC) + timedelta(minutes=1),
        )


def test_real_mldsa_receipt_is_bound_to_ledger_evidence(tmp_path):
    pytest.importorskip("pqcrypto")
    signer = MLDSA65Signer()
    binder = TemporalBinder(signer=signer)
    evidence = {"technique_id": "T1059.001", "source": "authorized-lab"}
    signed_payload = {
        "payload": commitment(evidence=evidence),
        "metadata": {"purpose": "purple-team-evidence"},
        "prev_chain_hash": "0" * 128,
        "app_id": "shadow313-nexus-api",
        "app_version": "4.0.0",
    }
    bind_receipt = binder.create(signed_payload).to_dict()
    ledger = EvidenceLedger(tmp_path / "evidence.sqlite3")
    verifier = pinned_313_bind_verifier(signer.public_key)

    stored = append_one(
        ledger, evidence=evidence, bind_receipt=bind_receipt, receipt_verifier=verifier
    )

    assert stored["status"] == "committed"
    assert ledger.verify(receipt_verifier=verifier)["valid"] is True



def test_execution_ticket_requires_committed_evidence(tmp_path):
    ledger = EvidenceLedger(tmp_path / "execution.sqlite3")
    with pytest.raises(EvidenceLedgerError, match="matching committed evidence"):
        ledger.issue_execution_ticket(
            execution_id="EXEC-WITHOUT-EVIDENCE",
            engagement_id="ENG-1",
            target="lab-host-01",
            test_id="T1059.001-validation",
            technique_id="T1059.001",
            authorization_ref="change-ticket-123",
            executor_ref="runner-1",
            evidence_ids=["evt-missing"],
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )



def test_execution_ticket_rejects_evidence_for_different_target(tmp_path):
    ledger = EvidenceLedger(tmp_path / "execution.sqlite3")
    append_one(
        ledger,
        engagement_id="ENG-1",
        execution_id="EXEC-CONTEXT-1",
        evidence_id="evt-1",
        evidence={
            "authorization_ref": "change-ticket-123",
            "target": "lab-host-01",
            "test_id": "T1059.001-validation",
            "technique_id": "T1059.001",
            "executor_ref": "runner-1",
            "executor_evidence": {"source": "lab-siem"},
        },
    )

    with pytest.raises(EvidenceLedgerError, match="does not match committed signed evidence"):
        ledger.issue_execution_ticket(
            execution_id="EXEC-CONTEXT-1",
            engagement_id="ENG-1",
            target="different-host",
            test_id="T1059.001-validation",
            technique_id="T1059.001",
            authorization_ref="change-ticket-123",
            executor_ref="runner-1",
            evidence_ids=["evt-1"],
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
