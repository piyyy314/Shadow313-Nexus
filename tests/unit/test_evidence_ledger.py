import sqlite3

import pytest

from shadow313.tools.purpleteam.evidence_ledger import (
    EvidenceLedger,
    EvidenceLedgerError,
)


def receipt(bind_id="313-BIND-abc123"):
    return {
        "bind_id": bind_id,
        "signature_algorithm": "ML-DSA-65",
        "signature": "test-signature",
        "public_key": "test-public-key",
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
        "bind_receipt": receipt(),
        "receipt_verifier": trusted,
    }
    values.update(overrides)
    return ledger.append(**values)


def test_append_and_verify_receipt_linked_chain(tmp_path):
    ledger = EvidenceLedger(tmp_path / "private" / "evidence.sqlite3")
    first = append_one(ledger)
    second = append_one(
        ledger,
        execution_id="EXEC-002",
        evidence_id="EVT-002",
        bind_receipt=receipt("313-BIND-def456"),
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
