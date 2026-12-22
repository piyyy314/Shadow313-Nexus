"""Durable append-only evidence ledger for authorized purple-team engagements.

Each record is linked to a 313-BIND receipt. Receipt trust is delegated to an
injected verifier that must validate the receipt against the deployment's
pinned trusted public key; this module never treats a receipt-shaped dict as
cryptographic proof by itself.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

ZERO_HASH = "0" * 128
ReceiptVerifier = Callable[[dict[str, Any]], bool]


def pinned_313_bind_verifier(trusted_public_key: bytes) -> ReceiptVerifier:
    """Build a verifier that checks ML-DSA-65 receipts against a pinned key."""
    if not isinstance(trusted_public_key, bytes) or not trusted_public_key:
        raise EvidenceLedgerError("A non-empty pinned 313-BIND public key is required.")

    def verify(receipt: dict[str, Any]) -> bool:
        from shadow313.quantum_platform.binding import TemporalBinder

        return TemporalBinder.verify(
            receipt,
            trusted_public_key=trusted_public_key,
        )

    return verify


class EvidenceLedgerError(RuntimeError):
    """Raised when evidence cannot be safely committed or verified."""


def _canonical_json(value: dict[str, Any]) -> str:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise EvidenceLedgerError("Evidence record must be finite JSON data.") from exc


def _required_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise EvidenceLedgerError(f"{field} must be a non-empty trimmed string.")
    return value


class EvidenceLedger:
    """SQLite-backed append-only ledger with receipt-gated evidence records."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path).expanduser()
        self._prepare_path()
        self._initialize()

    def _prepare_path(self) -> None:
        path = self.database_path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink():
            raise EvidenceLedgerError("Evidence database must not be a symlink.")
        if os.name == "posix":
            if path.parent.stat().st_mode & 0o077:
                raise EvidenceLedgerError(
                    "Evidence database directory must be owner-only (mode 0700)."
                )
            if path.exists() and path.stat().st_mode & 0o077:
                raise EvidenceLedgerError(
                    "Evidence database permissions must be owner-only (mode 0600)."
                )
            if not path.exists():
                descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(descriptor)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS purple_evidence (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    execution_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    bind_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    UNIQUE (engagement_id, execution_id, evidence_id)
                );
                CREATE TRIGGER IF NOT EXISTS purple_evidence_no_update
                BEFORE UPDATE ON purple_evidence
                BEGIN
                    SELECT RAISE(ABORT, 'purple evidence ledger is append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS purple_evidence_no_delete
                BEFORE DELETE ON purple_evidence
                BEGIN
                    SELECT RAISE(ABORT, 'purple evidence ledger is append-only');
                END;
                """
            )
        finally:
            connection.close()

    @staticmethod
    def _verify_receipt(
        receipt: dict[str, Any],
        receipt_verifier: ReceiptVerifier | None,
        commitment: dict[str, Any],
    ) -> str:
        if not isinstance(receipt, dict):
            raise EvidenceLedgerError("A 313-BIND receipt object is required.")
        bind_id = _required_text(receipt.get("bind_id"), "receipt.bind_id")
        signed_envelope = receipt.get("payload")
        signed_payload = (
            signed_envelope.get("payload") if isinstance(signed_envelope, dict) else None
        )
        if signed_payload != commitment:
            raise EvidenceLedgerError(
                "313-BIND receipt does not commit to this exact evidence record."
            )
        if receipt_verifier is None:
            raise EvidenceLedgerError("A trusted 313-BIND receipt verifier is required.")
        try:
            trusted = receipt_verifier(receipt)
        except Exception as exc:
            raise EvidenceLedgerError("313-BIND receipt verification failed.") from exc
        if trusted is not True:
            raise EvidenceLedgerError("313-BIND receipt is not trusted and verified.")
        return bind_id

    @staticmethod
    def _commitment(record: dict[str, Any]) -> dict[str, Any]:
        evidence = record.get("evidence")
        if not isinstance(evidence, dict):
            raise EvidenceLedgerError("Evidence record payload must be a JSON object.")
        evidence_hash = hashlib.sha3_256(
            _canonical_json(evidence).encode("utf-8")
        ).hexdigest()
        return {
            "engagement_id": record.get("engagement_id"),
            "execution_id": record.get("execution_id"),
            "evidence_id": record.get("evidence_id"),
            "evidence_type": record.get("evidence_type"),
            "evidence_sha3_256": evidence_hash,
        }

    def append(
        self,
        *,
        engagement_id: str,
        execution_id: str,
        evidence_id: str,
        evidence_type: str,
        evidence: dict[str, Any],
        bind_receipt: dict[str, Any],
        receipt_verifier: ReceiptVerifier | None,
    ) -> dict[str, Any]:
        """Verify a pinned 313-BIND receipt, then atomically append one record."""
        engagement_id = _required_text(engagement_id, "engagement_id")
        execution_id = _required_text(execution_id, "execution_id")
        evidence_id = _required_text(evidence_id, "evidence_id")
        evidence_type = _required_text(evidence_type, "evidence_type")
        if not isinstance(evidence, dict):
            raise EvidenceLedgerError("evidence must be a JSON object.")
        record = {
            "engagement_id": engagement_id,
            "execution_id": execution_id,
            "evidence_id": evidence_id,
            "evidence_type": evidence_type,
            "evidence": evidence,
            "bind_receipt": bind_receipt,
        }
        bind_id = self._verify_receipt(
            bind_receipt, receipt_verifier, self._commitment(record)
        )
        record_json = _canonical_json(record)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute(
                "SELECT record_hash FROM purple_evidence ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous_hash = previous["record_hash"] if previous else ZERO_HASH
            record_hash = hashlib.sha3_512(
                (previous_hash + ":" + record_json).encode("utf-8")
            ).hexdigest()
            cursor = connection.execute(
                """
                INSERT INTO purple_evidence (
                    engagement_id, execution_id, evidence_id, bind_id,
                    record_json, previous_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    engagement_id,
                    execution_id,
                    evidence_id,
                    bind_id,
                    record_json,
                    previous_hash,
                    record_hash,
                ),
            )
            sequence = cursor.lastrowid
            connection.execute("COMMIT")
            return {
                "sequence": sequence,
                "engagement_id": engagement_id,
                "execution_id": execution_id,
                "evidence_id": evidence_id,
                "bind_id": bind_id,
                "previous_hash": previous_hash,
                "record_hash": record_hash,
                "status": "committed",
            }
        except sqlite3.IntegrityError as exc:
            connection.execute("ROLLBACK")
            raise EvidenceLedgerError(
                "Evidence record conflicts with an existing ledger entry."
            ) from exc
        except Exception:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            connection.close()

    def verify(
        self,
        *,
        receipt_verifier: ReceiptVerifier | None,
    ) -> dict[str, Any]:
        """Recompute every link and revalidate every pinned receipt."""
        connection = self._connect()
        try:
            rows = connection.execute(
                "SELECT sequence, record_json, previous_hash, record_hash, bind_id "
                "FROM purple_evidence ORDER BY sequence ASC"
            ).fetchall()
        finally:
            connection.close()

        previous_hash = ZERO_HASH
        valid = True
        checked = 0
        invalid_sequences: list[int] = []
        for row in rows:
            checked += 1
            row_valid = False
            try:
                record = json.loads(row["record_json"])
                if not isinstance(record, dict):
                    raise ValueError("record must be an object")
                bind_id = self._verify_receipt(
                    record.get("bind_receipt"),
                    receipt_verifier,
                    self._commitment(record),
                )
                expected_hash = hashlib.sha3_512(
                    (previous_hash + ":" + _canonical_json(record)).encode("utf-8")
                ).hexdigest()
                row_valid = bool(
                    row["sequence"] == checked
                    and row["previous_hash"] == previous_hash
                    and row["record_hash"] == expected_hash
                    and row["bind_id"] == bind_id
                    and record.get("engagement_id")
                    and record.get("execution_id")
                    and record.get("evidence_id")
                )
            except (EvidenceLedgerError, TypeError, ValueError, json.JSONDecodeError):
                row_valid = False
            if not row_valid:
                valid = False
                invalid_sequences.append(row["sequence"])
            previous_hash = row["record_hash"]

        return {
            "valid": valid and not invalid_sequences,
            "receipt_trust_checked": receipt_verifier is not None,
            "records_checked": checked,
            "invalid_sequences": invalid_sequences,
            "head_hash": previous_hash,
        }
