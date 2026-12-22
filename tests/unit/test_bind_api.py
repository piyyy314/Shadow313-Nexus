"""Production API tests for signed, persistent 313-BIND receipts."""

import base64
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from shadow313.api.server import create_app


def _client(monkeypatch, db_path):
    monkeypatch.setenv("SHADOW313_ENV", "development")
    monkeypatch.setenv("SHADOW313_BIND_DB_PATH", str(db_path))
    return TestClient(create_app(api_key="bind-api-test-key"))


def test_bind_api_creates_real_mldsa65_signature_and_persists_receipt(
    tmp_path, monkeypatch
):
    pytest.importorskip("pqcrypto")
    from shadow313.quantum_platform import binding as binding_module

    signer = binding_module.MLDSA65Signer()
    binder = binding_module.TemporalBinder(signer=signer, max_wait_seconds=10)
    monkeypatch.setattr(binding_module.MLDSA65Signer, "load_or_create", lambda: signer)
    monkeypatch.setenv(
        "SHADOW313_BIND_TRUSTED_PUBLIC_KEY",
        base64.b64encode(signer.public_key).decode("ascii"),
    )

    db_path = tmp_path / "bind" / "receipts.sqlite3"
    client = _client(monkeypatch, db_path)
    headers = {"X-API-Key": "bind-api-test-key"}
    response = client.post(
        "/api/bind/create",
        headers=headers,
        json={"payload": {"customer_ref": "ACME-001"}, "metadata": {"purpose": "contract"}},
    )

    assert response.status_code == 200
    receipt = response.json()
    assert receipt["signature_algorithm"] == "ML-DSA-65"
    assert receipt["signature_status"] == "SIGNED"
    assert receipt["timestamp_ns"] % 1000 == 313
    assert binder.verify(receipt, trusted_public_key=signer.public_key)

    verification = client.get(f"/api/bind/{receipt['bind_id']}/verify", headers=headers)
    assert verification.status_code == 200
    assert verification.json()["verified"] is True
    assert verification.json()["trust_status"] == "TRUSTED"

    # A new app instance reads the same durable receipt database.
    second_client = _client(monkeypatch, db_path)
    fetched = second_client.get(f"/api/bind/{receipt['bind_id']}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json() == receipt
    listed = second_client.get("/api/bind", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["count"] == 1

    # Receipt retrieval must enforce the same API-key boundary as creation.
    unauthenticated = client.get(f"/api/bind/{receipt['bind_id']}")
    assert unauthenticated.status_code == 401


def test_bind_api_fails_closed_when_signer_is_unavailable(tmp_path, monkeypatch):
    from shadow313.quantum_platform import binding as binding_module

    def unavailable_signer(cls, *args, **kwargs):
        raise RuntimeError("signing key unavailable")

    monkeypatch.setattr(
        binding_module.MLDSA65Signer,
        "load_or_create",
        classmethod(unavailable_signer),
    )
    client = _client(monkeypatch, tmp_path / "bind" / "receipts.sqlite3")
    response = client.post(
        "/api/bind/create",
        headers={"X-API-Key": "bind-api-test-key"},
        json={"payload": {"must_not_be_unsigned": True}},
    )

    assert response.status_code == 503
    assert "no unsigned receipt" in response.json()["detail"].lower()
    db_path = tmp_path / "bind" / "receipts.sqlite3"
    if db_path.exists():
        with sqlite3.connect(db_path) as connection:
            count = connection.execute("SELECT COUNT(*) FROM bind_receipts").fetchone()[0]
        assert count == 0


def test_bind_verification_does_not_require_private_keychain(tmp_path, monkeypatch):
    pytest.importorskip("pqcrypto")
    from shadow313.quantum_platform import binding as binding_module

    signer = binding_module.MLDSA65Signer()

    def available_keychain(cls, *args, **kwargs):
        return signer

    monkeypatch.setattr(
        binding_module.MLDSA65Signer,
        "load_or_create",
        classmethod(available_keychain),
    )
    monkeypatch.setenv(
        "SHADOW313_BIND_TRUSTED_PUBLIC_KEY",
        base64.b64encode(signer.public_key).decode("ascii"),
    )

    db_path = tmp_path / "bind" / "receipts.sqlite3"
    first_client = _client(monkeypatch, db_path)
    headers = {"X-API-Key": "bind-api-test-key"}
    created = first_client.post(
        "/api/bind/create",
        headers=headers,
        json={"payload": {"verification": "public-key-only"}},
    )
    assert created.status_code == 200
    receipt = created.json()

    def unavailable_keychain(cls, *args, **kwargs):
        raise RuntimeError("OS keychain intentionally unavailable in verification test")

    monkeypatch.setattr(
        binding_module.MLDSA65Signer,
        "load_or_create",
        classmethod(unavailable_keychain),
    )
    second_client = _client(monkeypatch, db_path)
    verification = second_client.get(
        f"/api/bind/{receipt['bind_id']}/verify",
        headers=headers,
    )

    assert verification.status_code == 200
    assert verification.json()["signature_valid"] is True
    assert verification.json()["chain_valid"] is True
    assert verification.json()["verified"] is True

def test_bind_verification_rejects_tampered_persisted_receipt(tmp_path, monkeypatch):
    pytest.importorskip("pqcrypto")
    from shadow313.quantum_platform import binding as binding_module

    signer = binding_module.MLDSA65Signer()
    binder = binding_module.TemporalBinder(signer=signer, max_wait_seconds=10)
    monkeypatch.setattr(binding_module.MLDSA65Signer, "load_or_create", lambda: signer)
    monkeypatch.setenv(
        "SHADOW313_BIND_TRUSTED_PUBLIC_KEY",
        base64.b64encode(signer.public_key).decode("ascii"),
    )

    db_path = tmp_path / "bind" / "receipts.sqlite3"
    client = _client(monkeypatch, db_path)
    headers = {"X-API-Key": "bind-api-test-key"}
    created = client.post(
        "/api/bind/create",
        headers=headers,
        json={"payload": {"invoice": "INV-001"}},
    )
    assert created.status_code == 200
    receipt = created.json()

    tampered = dict(receipt)
    tampered["payload"] = dict(tampered["payload"])
    tampered["payload"]["payload"] = {"invoice": "INV-FORGED"}
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "UPDATE bind_receipts SET receipt_json = ? WHERE bind_id = ?",
            (json.dumps(tampered), receipt["bind_id"]),
        )

    verification = client.get(
        f"/api/bind/{receipt['bind_id']}/verify",
        headers=headers,
    )
    assert verification.status_code == 200
    assert verification.json()["signature_valid"] is False
    assert verification.json()["verified"] is False

def test_bind_verification_rejects_broken_predecessor_link(tmp_path, monkeypatch):
    pytest.importorskip("pqcrypto")
    from shadow313.quantum_platform import binding as binding_module

    signer = binding_module.MLDSA65Signer()
    binder = binding_module.TemporalBinder(signer=signer, max_wait_seconds=10)
    monkeypatch.setattr(binding_module.MLDSA65Signer, "load_or_create", lambda: signer)
    monkeypatch.setenv(
        "SHADOW313_BIND_TRUSTED_PUBLIC_KEY",
        base64.b64encode(signer.public_key).decode("ascii"),
    )

    db_path = tmp_path / "bind" / "receipts.sqlite3"
    client = _client(monkeypatch, db_path)
    headers = {"X-API-Key": "bind-api-test-key"}
    first = client.post("/api/bind/create", headers=headers, json={"payload": {"n": 1}})
    second = client.post("/api/bind/create", headers=headers, json={"payload": {"n": 2}})
    assert first.status_code == second.status_code == 200

    second_id = second.json()["bind_id"]
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "UPDATE bind_receipts SET chain_hash = ? WHERE bind_id = ?",
            ("sha3_512:" + "f" * 128, first.json()["bind_id"]),
        )

    verification = client.get(f"/api/bind/{second_id}/verify", headers=headers)
    assert verification.status_code == 200
    assert verification.json()["signature_valid"] is True
    assert verification.json()["chain_valid"] is False
    assert verification.json()["verified"] is False


def test_bind_verification_rejects_tampered_ancestor_receipt_json(tmp_path, monkeypatch):
    pytest.importorskip("pqcrypto")
    from shadow313.quantum_platform import binding as binding_module

    signer = binding_module.MLDSA65Signer()
    binder = binding_module.TemporalBinder(signer=signer, max_wait_seconds=10)
    monkeypatch.setattr(binding_module.MLDSA65Signer, "load_or_create", lambda: signer)
    monkeypatch.setenv(
        "SHADOW313_BIND_TRUSTED_PUBLIC_KEY",
        base64.b64encode(signer.public_key).decode("ascii"),
    )

    db_path = tmp_path / "bind" / "receipts.sqlite3"
    client = _client(monkeypatch, db_path)
    headers = {"X-API-Key": "bind-api-test-key"}
    first = client.post("/api/bind/create", headers=headers, json={"payload": {"n": 1}})
    second = client.post("/api/bind/create", headers=headers, json={"payload": {"n": 2}})
    assert first.status_code == second.status_code == 200

    tampered = dict(first.json())
    tampered["payload"] = dict(tampered["payload"])
    tampered["payload"]["payload"] = {"n": "forged"}
    with sqlite3.connect(db_path) as connection:
        # Leave the separately stored chain_hash untouched: only the ancestor
        # receipt body is corrupted, which a one-link check would miss.
        connection.execute(
            "UPDATE bind_receipts SET receipt_json = ? WHERE bind_id = ?",
            (json.dumps(tampered), first.json()["bind_id"]),
        )

    verification = client.get(
        f"/api/bind/{second.json()['bind_id']}/verify", headers=headers
    )
    assert verification.status_code == 200
    assert verification.json()["signature_valid"] is True
    assert verification.json()["chain_valid"] is False
    assert verification.json()["verified"] is False



def test_public_313_bind_ui_never_fabricates_receipts():
    repository_root = Path(__file__).resolve().parents[2]
    html = (repository_root / "index.html").read_text(encoding="utf-8")
    binding_section = html.split('id="binding-demo"', 1)[1].split(
        "<!-- ============================================================ ALGORITHM LIBRARY -->",
        1,
    )[0]

    assert "ML-DSA-65" in binding_section
    assert "No synthetic receipt is presented as evidence." in binding_section
    assert "Fail closed" in binding_section
    for forbidden in (
        "Generate 313 Bind",
        "dilithium3:",
        'id="bind-generate-btn"',
        'id="bind-main-count"',
        "bh-ts",
        "bh-ph",
        "bh-sig",
        "bh-bid",
        "stat-binds",
        "313-BIND-" + "${randHex",
    ):
        assert forbidden not in html
