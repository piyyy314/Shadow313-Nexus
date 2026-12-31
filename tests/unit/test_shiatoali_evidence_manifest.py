# Ruff's S101 rule is intentionally disabled for pytest assertions.
# ruff: noqa: S101
from __future__ import annotations

from copy import deepcopy

import pytest

from shadow313.v4.shiatoali.evidence_manifest import (
    build_evidence_manifest,
    sign_evidence_manifest,
    verify_evidence_manifest,
)


def sample_event(event_id="evt-1"):
    return {
        "event_id": event_id,
        "timestamp": "2026-12-26T10:00:00+00:00",
        "host": "endpoint-01",
        "event_type": "process_creation",
        "message": "powershell.exe -EncodedCommand [REDACTED]",
    }


def sample_alert(alert_id="alert-1"):
    return {
        "alert_id": alert_id,
        "event_id": "evt-1",
        "severity": "high",
        "rule_id": "suspicious_powershell",
    }


def test_manifest_is_stable_for_same_snapshot_and_verifies():
    case = {"case_id": "case-1"}
    events = [sample_event()]
    alerts = [sample_alert()]

    first = build_evidence_manifest(case, events, alerts, generated_at="2026-12-26T10:05:00Z")
    second = build_evidence_manifest(case, events, alerts, generated_at="2026-12-26T10:05:00+00:00")

    assert first["manifest_sha256"] == second["manifest_sha256"]
    assert first["evidence_count"] == 2
    assert verify_evidence_manifest(first)["valid"] is True


def test_manifest_detects_record_and_metadata_tampering():
    manifest = build_evidence_manifest(
        {"case_id": "case-2"},
        [sample_event()],
        [sample_alert()],
        generated_at="2026-12-26T10:05:00Z",
    )
    altered_record = deepcopy(manifest)
    altered_record["entries"][0]["record"]["message"] = "modified"
    assert verify_evidence_manifest(altered_record)["valid"] is False

    altered_metadata = deepcopy(manifest)
    altered_metadata["case_id"] = "another-case"
    assert verify_evidence_manifest(altered_metadata)["valid"] is False


def test_verifier_rejects_malformed_record_types_and_non_finite_values():
    manifest = build_evidence_manifest(
        {"case_id": "case-malformed"},
        [sample_event()],
        [sample_alert()],
        generated_at="2026-12-26T10:05:00Z",
    )
    malformed_type = deepcopy(manifest)
    malformed_type["entries"][0]["record_type"] = []
    assert verify_evidence_manifest(malformed_type)["valid"] is False

    non_finite = deepcopy(manifest)
    non_finite["entries"][0]["record"]["unexpected"] = float("nan")
    result = verify_evidence_manifest(non_finite)
    assert result["valid"] is False
    assert any("non-canonical" in error for error in result["errors"])


def test_manifest_rejects_duplicate_ids_and_oversized_exports():
    try:
        build_evidence_manifest(
            {"case_id": "case-3"},
            [sample_event(), sample_event()],
            [],
        )
    except ValueError as exc:
        assert "duplicate event ID" in str(exc)
    else:
        raise AssertionError("duplicate evidence identifiers must be rejected")

    try:
        build_evidence_manifest(
            {"case_id": "case-4"},
            [sample_event(f"evt-{index}") for index in range(2001)],
            [],
        )
    except ValueError as exc:
        assert "export limit" in str(exc)
    else:
        raise AssertionError("oversized evidence exports must be rejected")


def test_evidence_manifest_api_is_authenticated_and_audited(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from shadow313.api.server import create_app
    from shadow313.v4.shiatoali.service import EventInput, ShiatoAliStore

    database = tmp_path / "evidence-manifest.sqlite3"
    monkeypatch.setenv("SHIAATOALI_DB_PATH", str(database))
    store = ShiatoAliStore(database)
    ingested = store.ingest(
        EventInput(
            source="windows",
            host="endpoint-manifest",
            event_type="process_creation",
            message="powershell.exe -EncodedCommand AAAA",
            severity="high",
            timestamp="2026-12-26T10:00:00+00:00",
            event_id="manifest-event-1",
        )
    )
    case = store.create_case(
        title="Evidence manifest API test",
        alert_id=ingested["alerts_created"][0]["alert_id"],
        created_by="test-analyst",
    )
    client = TestClient(create_app(api_key="manifest-test-key"))
    endpoint = f"/api/shiatoali/cases/{case['case_id']}/evidence-manifest"

    denied = client.get(endpoint)
    assert denied.status_code == 401

    response = client.get(endpoint, headers={"x-api-key": "manifest-test-key"})
    assert response.status_code == 200, response.text
    manifest = response.json()
    assert manifest["evidence_count"] == 2
    assert verify_evidence_manifest(manifest)["valid"] is True
    assert manifest["audit"]["audit_status"] == "recorded"

    audited_case = store.get_case(case["case_id"])
    export_activity = next(
        item for item in audited_case["activity"] if item["action"] == "evidence_manifest_exported"
    )
    assert manifest["manifest_sha256"] in export_activity["details"]

    missing = client.get(
        "/api/shiatoali/cases/not-a-case/evidence-manifest",
        headers={"x-api-key": "manifest-test-key"},
    )
    assert missing.status_code == 404



def test_ed25519_signature_verifies_and_trusted_key_is_enforced():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    raw_private = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    trusted_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    manifest = build_evidence_manifest(
        {"case_id": "case-signed"},
        [sample_event()],
        [sample_alert()],
        generated_at="2026-12-26T10:05:00Z",
    )
    signed = sign_evidence_manifest(manifest, raw_private, key_id="ci-evidence-key-01")

    verified = verify_evidence_manifest(
        signed,
        trusted_public_key=trusted_public,
        require_signature=True,
    )
    assert verified["valid"] is True
    assert verified["signature_valid"] is True
    assert verified["signing_key_id"] == "ci-evidence-key-01"

    altered_key_id = deepcopy(signed)
    altered_key_id["signing_key_id"] = "trusted-key-impersonation"
    assert verify_evidence_manifest(altered_key_id)["valid"] is False

    altered = deepcopy(signed)
    altered["entries"][0]["record"]["message"] = "tampered after signing"
    assert verify_evidence_manifest(altered, require_signature=True)["valid"] is False

    other_key = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    assert verify_evidence_manifest(
        signed,
        trusted_public_key=other_key,
        require_signature=True,
    )["valid"] is False


def test_verifier_rejects_missing_signed_metadata_without_raising():
    manifest = build_evidence_manifest(
        {"case_id": "case-missing-metadata"},
        [sample_event()],
        [],
        generated_at="2026-12-26T10:05:00Z",
    )
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    raw_private = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    signed = sign_evidence_manifest(manifest, raw_private)
    for field in ("evidence_count", "manifest_sha256"):
        altered = deepcopy(signed)
        altered.pop(field)
        result = verify_evidence_manifest(altered, require_signature=True)
        assert result["valid"] is False
        assert result["errors"]


def test_timestamp_outside_utc_range_is_rejected():
    with pytest.raises(ValueError, match="representable"):
        build_evidence_manifest(
            {"case_id": "case-overflow"},
            [],
            [],
            generated_at="0001-01-01T00:00:00+01:00",
        )


def test_unsigned_manifest_fails_when_signature_is_required():
    manifest = build_evidence_manifest(
        {"case_id": "case-requires-signature"},
        [sample_event()],
        [],
        generated_at="2026-12-26T10:05:00Z",
    )
    result = verify_evidence_manifest(manifest, require_signature=True)
    assert result["valid"] is False
    assert any("signature is required" in error for error in result["errors"])



def test_api_signs_exports_when_configured_and_fails_closed_when_required(tmp_path, monkeypatch):
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from fastapi.testclient import TestClient

    from shadow313.api.server import create_app
    from shadow313.v4.shiatoali.service import EventInput, ShiatoAliStore

    database = tmp_path / "signed-evidence.sqlite3"
    monkeypatch.setenv("SHIAATOALI_DB_PATH", str(database))
    store = ShiatoAliStore(database)
    ingested = store.ingest(
        EventInput(
            source="windows",
            host="signed-endpoint",
            event_type="process_creation",
            message="powershell.exe -EncodedCommand AAAA",
            severity="high",
            timestamp="2026-12-26T10:00:00+00:00",
            event_id="signed-api-event",
        )
    )
    case = store.create_case(
        title="Signed evidence API test",
        alert_id=ingested["alerts_created"][0]["alert_id"],
        created_by="test-analyst",
    )
    private_key = Ed25519PrivateKey.generate()
    raw_private = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    trusted_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setenv(
        "SHIAATOALI_EVIDENCE_SIGNING_KEY",
        base64.b64encode(raw_private).decode("ascii"),
    )
    monkeypatch.setenv("SHIAATOALI_EVIDENCE_SIGNING_KEY_ID", "test-signing-key")
    monkeypatch.setenv("SHIAATOALI_EVIDENCE_SIGNING_REQUIRED", "true")

    client = TestClient(create_app(api_key="signed-evidence-test-key"))
    endpoint = f"/api/shiatoali/cases/{case['case_id']}/evidence-manifest"
    response = client.get(endpoint, headers={"x-api-key": "signed-evidence-test-key"})
    assert response.status_code == 200, response.text
    assert verify_evidence_manifest(
        response.json(),
        trusted_public_key=trusted_public,
        require_signature=True,
    )["valid"] is True

    monkeypatch.delenv("SHIAATOALI_EVIDENCE_SIGNING_KEY")
    unavailable = client.get(
        endpoint,
        headers={"x-api-key": "signed-evidence-test-key"},
    )
    assert unavailable.status_code == 503
