"""Tamper-evident evidence manifests for ShiatoAli case exports.

SHA-256 digests detect changes after export; optional Ed25519 signatures bind a manifest
identity to a separately trusted signing key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

SCHEMA_VERSION = "shiatoali-evidence-manifest/v1"
MAX_EVIDENCE_RECORDS = 2_000


def _canonical_json(value: Any) -> bytes:
    """Serialize JSON-compatible data in a stable, strict representation."""
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("evidence must contain finite JSON-compatible values") from exc
    return encoded.encode("utf-8")


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _manifest_digest(
    schema_version: str,
    case_id: str,
    generated_at: str,
    entries: list[dict[str, Any]],
) -> str:
    digest_payload = {
        "schema_version": schema_version,
        "case_id": case_id,
        "generated_at": generated_at,
        "entries": [
            {
                "record_type": entry["record_type"],
                "record_id": entry["record_id"],
                "sha256": entry["sha256"],
            }
            for entry in entries
        ],
    }
    return _sha256(digest_payload)


def build_evidence_manifest(
    case: dict[str, Any],
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Create a bounded manifest containing evidence records and per-record hashes."""
    if not isinstance(case, dict) or not isinstance(case.get("case_id"), str):
        raise ValueError("case must contain a case_id")
    if not case["case_id"].strip():
        raise ValueError("case_id must not be empty")
    if not isinstance(events, list) or not isinstance(alerts, list):
        raise ValueError("events and alerts must be lists")
    if len(events) + len(alerts) > MAX_EVIDENCE_RECORDS:
        raise ValueError(f"evidence exceeds the {MAX_EVIDENCE_RECORDS}-record export limit")

    timestamp = generated_at or datetime.now(UTC).isoformat()
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except (AttributeError, OverflowError, ValueError) as exc:
        raise ValueError("generated_at must be a representable ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError("generated_at must include a timezone")
    try:
        timestamp = parsed.astimezone(UTC).isoformat()
    except OverflowError as exc:
        raise ValueError("generated_at is outside the supported UTC range") from exc

    records: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[tuple[str, str]] = set()
    for record_type, items, id_field in (
        ("event", events, "event_id"),
        ("alert", alerts, "alert_id"),
    ):
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("each evidence record must be an object")
            record_id = item.get(id_field)
            if not isinstance(record_id, str) or not record_id.strip():
                raise ValueError(f"each {record_type} must contain a non-empty {id_field}")
            identity = (record_type, record_id)
            if identity in seen:
                raise ValueError(f"duplicate {record_type} ID in evidence")
            seen.add(identity)
            records.append((record_type, record_id, item))

    records.sort(key=lambda item: (item[0], item[1]))
    entries = [
        {
            "record_type": record_type,
            "record_id": record_id,
            "sha256": _sha256(record),
            "record": record,
        }
        for record_type, record_id, record in records
    ]
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "case_id": case["case_id"],
        "generated_at": timestamp,
        "evidence_count": len(entries),
        "entries": entries,
    }
    manifest["manifest_sha256"] = _manifest_digest(
        SCHEMA_VERSION,
        case["case_id"],
        timestamp,
        entries,
    )
    manifest["integrity_semantics"] = (
        "SHA-256 integrity checks only; this unsigned manifest does not "
        "independently authenticate its creator or source system."
    )
    return manifest


def verify_evidence_manifest(
    manifest: dict[str, Any],
    *,
    trusted_public_key: bytes | None = None,
    require_signature: bool = False,
) -> dict[str, Any]:
    """Verify record hashes and the manifest digest without trusting supplied hashes."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return {"valid": False, "errors": ["manifest must be an object"]}
    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append("unsupported schema_version")
    case_id = manifest.get("case_id")
    generated_at = manifest.get("generated_at")
    entries = manifest.get("entries")
    if not isinstance(case_id, str) or not case_id.strip():
        errors.append("invalid case_id")
    if not isinstance(generated_at, str) or not generated_at:
        errors.append("invalid generated_at")
    if not isinstance(entries, list) or len(entries) > MAX_EVIDENCE_RECORDS:
        errors.append("invalid or oversized entries list")
    if errors:
        return {"valid": False, "errors": errors}
    evidence_count = manifest.get("evidence_count")
    manifest_hash = manifest.get("manifest_sha256")
    if type(evidence_count) is not int or evidence_count != len(entries):
        errors.append("evidence_count does not match entries")
    if not isinstance(manifest_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", manifest_hash):
        errors.append("manifest_sha256 must be a lowercase SHA-256 digest")
    if errors:
        return {"valid": False, "errors": errors}

    seen: set[tuple[str, str]] = set()
    normalized_entries: list[dict[str, Any]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"entry {index} is not an object")
            continue
        record_type = entry.get("record_type")
        record_id = entry.get("record_id")
        record = entry.get("record")
        supplied_hash = entry.get("sha256")
        if not isinstance(record_type, str) or record_type not in {"event", "alert"}:
            errors.append(f"entry {index} has an invalid record_type")
            continue
        if not isinstance(record_id, str) or not record_id:
            errors.append(f"entry {index} has an invalid record_id")
            continue
        identity = (record_type, record_id)
        if identity in seen:
            errors.append(f"entry {index} duplicates a record identity")
            continue
        seen.add(identity)
        if not isinstance(record, dict):
            errors.append(f"entry {index} has no evidence record")
            continue
        expected_id_field = "event_id" if record_type == "event" else "alert_id"
        if record.get(expected_id_field) != record_id:
            errors.append(f"entry {index} record identity does not match its metadata")
            continue
        try:
            actual_hash = _sha256(record)
        except ValueError:
            errors.append(f"entry {index} contains non-canonical evidence values")
            continue
        if not isinstance(supplied_hash, str) or actual_hash != supplied_hash:
            errors.append(f"entry {index} SHA-256 mismatch")
        normalized_entries.append(
            {
                "record_type": record_type,
                "record_id": record_id,
                "sha256": supplied_hash,
            }
        )

    try:
        parsed = datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("timezone required")
        canonical_timestamp = parsed.astimezone(UTC).isoformat()
        expected_manifest_hash = _manifest_digest(
            SCHEMA_VERSION,
            case_id,
            canonical_timestamp,
            normalized_entries,
        )
        if manifest.get("manifest_sha256") != expected_manifest_hash:
            errors.append("manifest SHA-256 mismatch")
    except (AttributeError, OverflowError, TypeError, ValueError):
        errors.append("generated_at is not a valid representable timezone-aware ISO-8601 timestamp")

    signature_fields = (
        manifest.get("signature_algorithm"),
        manifest.get("signing_public_key"),
        manifest.get("signing_key_id"),
        manifest.get("signature"),
    )
    signature_present = any(value is not None for value in signature_fields)
    signature_valid: bool | None = None
    signing_key_id: str | None = None
    if not signature_present:
        if require_signature or trusted_public_key is not None:
            errors.append("a trusted Ed25519 signature is required")
    elif (
        manifest.get("signature_algorithm") != "Ed25519"
        or not all(isinstance(value, str) and value for value in signature_fields)
    ):
        errors.append("signature metadata is incomplete or unsupported")
    else:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            public_key = base64.b64decode(manifest["signing_public_key"], validate=True)
            signature = base64.b64decode(manifest["signature"], validate=True)
            if len(public_key) != 32 or len(signature) != 64:
                raise ValueError("invalid Ed25519 key or signature length")
            if trusted_public_key is not None and public_key != trusted_public_key:
                raise ValueError("signing public key does not match the trusted key")
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                signature, _signature_payload(manifest)
            )
            signature_valid = True
            signing_key_id = manifest["signing_key_id"]
        except ImportError:
            errors.append("signature verification requires the cryptography package")
        except (InvalidSignature, TypeError, ValueError):
            signature_valid = False
            errors.append("Ed25519 signature verification failed")

    return {
        "valid": not errors,
        "case_id": case_id,
        "verified_records": len(normalized_entries),
        "manifest_sha256": manifest.get("manifest_sha256"),
        "signature_valid": signature_valid,
        "signing_key_id": signing_key_id,
        "errors": errors,
    }


def _signature_payload(manifest: dict[str, Any]) -> bytes:
    """Bind the Ed25519 signature to the complete evidence-manifest identity."""
    return _canonical_json(
        {
            "schema_version": manifest["schema_version"],
            "case_id": manifest["case_id"],
            "generated_at": manifest["generated_at"],
            "evidence_count": manifest["evidence_count"],
            "manifest_sha256": manifest["manifest_sha256"],
            "signing_key_id": manifest["signing_key_id"],
        }
    )


def sign_evidence_manifest(
    manifest: dict[str, Any],
    private_key: bytes,
    *,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Attach an Ed25519 signature using a 32-byte raw private key.

    Private key material is supplied by the caller and is never embedded in the
    manifest. The public key is included so offline verifiers can validate the
    signature; callers must separately pin or trust that public key.
    """
    if not isinstance(private_key, bytes) or len(private_key) != 32:
        raise ValueError("Ed25519 private key must be exactly 32 raw bytes")
    if not verify_evidence_manifest(manifest)["valid"]:
        raise ValueError("only a valid evidence manifest can be signed")
    if key_id is not None and (
        not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128
    ):
        raise ValueError("key_id must be a non-empty string of at most 128 characters")
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise RuntimeError("Ed25519 signing requires the cryptography package") from exc

    signer = Ed25519PrivateKey.from_private_bytes(private_key)
    public_key = signer.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    signed = dict(manifest)
    signed["signature_algorithm"] = "Ed25519"
    signed["signing_public_key"] = base64.b64encode(public_key).decode("ascii")
    signed["signing_key_id"] = key_id or hashlib.sha256(public_key).hexdigest()[:24]
    signed["integrity_semantics"] = (
        "SHA-256 integrity checks plus an Ed25519 signature; callers must "
        "separately trust or pin the signing public key and source system."
    )
    signed["signature"] = base64.b64encode(signer.sign(_signature_payload(signed))).decode("ascii")
    return signed
