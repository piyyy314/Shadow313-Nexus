"""Behavioral regressions for the reproduced audit release blockers."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from shadow313.core.binding_sdk.binder import AppIdentity, Binder313, BindReceipt


def binder():
    return Binder313(AppIdentity(app_id="fixture", app_name="Fixture"))


def test_delivery_forces_tracking_of_ignored_artifacts():
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github"
        / "workflows"
        / "deliver.yml"
    )
    content = workflow.read_text()
    assert "delivery-records-${{ github.run_id }}" in content
    assert "retention-days: 30" in content
    assert "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9" in content
    assert "actions/upload-pages-artifact@" not in content
    assert "actions/deploy-pages@" not in content
    assert "git push origin HEAD:master" not in content
    assert "contents: write" not in content
    assert "commit-manifest:" not in content


def test_receipts_round_trip_metadata_sequence_and_full_signature():
    b = binder()
    for i in range(3):
        r = b.bind({"x": i}, {"source": "test", "nested": [i]})
        exported = r.to_dict()
        assert exported["signature"] == r.signature
        assert b.verify(BindReceipt(**exported), {"x": i})["valid"]
        assert not binder().verify(r, {"x": i})["valid"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("signature", "00"),
        ("chain_hash", "tampered"),
        ("prev_chain_hash", "fake"),
        ("sequence", 9),
        ("metadata", {"x": 1}),
        ("timestamp_ns", 313),
        ("signature_algorithm", "bogus"),
        ("public_key", "fake"),
        ("app_id", "other"),
        ("app_version", "fake"),
        ("bind_id", "fake"),
        ("receipt_format", 1),
    ],
)
def test_receipt_tampering_is_rejected(field, value):
    b = binder()
    r = b.bind({"fixture": True})
    setattr(r, field, value)
    assert not b.verify(r, {"fixture": True})["valid"]


def test_signing_failure_never_downgrades_or_advances_chain():
    b = binder()
    b._pyspx = SimpleNamespace(sign=lambda *_: (_ for _ in ()).throw(RuntimeError("fixture")))
    b._pyspx_sk = b"test"
    b._pyspx_pk = b"public"
    b._signing_algo = "SPHINCS+-SHAKE-128f"
    with pytest.raises(RuntimeError, match="fixture"):
        b.bind({"x": 1})
    assert b._sequence == 0 and b._prev_chain_hash == ""


def test_main_api_auth_unavailable_routes_and_lolbin(tmp_path, monkeypatch):
    from shadow313.api.server import create_app
    from shadow313_platform import event_bus

    monkeypatch.setenv(
        "SHADOW313_EVENT_STORE_PATH",
        str(tmp_path / "audit-api-events.sqlite3"),
    )
    monkeypatch.setattr(event_bus, "_default_bus", None)
    c = TestClient(create_app(api_key="test-fixture"))
    for path in ("/api/mobile/scan", "/api/scan/recon", "/api/scan/vuln"):
        assert c.post(path, json={}).status_code == 401
        r = c.post(path, json={}, headers={"X-API-Key": "test-fixture"})
        assert r.status_code == 200
        assert r.json()["status"] == "unavailable"
    for path in (
        "/api/mobile/status",
        "/api/mobile/alerts",
        "/api/mobile/findings",
        "/api/mobile/sessions",
        "/api/audit",
        "/api/audit/chain",
        "/api/stream",
    ):
        assert c.get(path).status_code == 401
        r = c.get(path, headers={"X-API-Key": "test-fixture"})
        assert r.status_code == 200
        assert r.json()["status"] == "unavailable"

    assert c.get("/api/events").status_code == 401
    events = c.get("/api/events", headers={"X-API-Key": "test-fixture"})
    assert events.status_code == 200
    assert events.json()["status"] == "ok"
    assert events.json()["storage"] == "sqlite"
    r = c.post(
        "/api/detect",
        json={
            "event": {"process_name": "mshta.exe", "command_line": "mshta.exe javascript:alert(1)"}
        },
        headers={"X-API-Key": "test-fixture"},
    )
    assert r.status_code == 200 and "error" not in r.json()["results"]["lolbin"]
    r = c.post(
        "/api/detect",
        content=b"x" * 1_048_577,
        headers={"X-API-Key": "test-fixture", "Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_mobile_api_token_applies_to_every_route():
    from shadow313.v4.mobile_api.mobile_api import MobileAPIModule

    m = MobileAPIModule.__new__(MobileAPIModule)
    m.out = SimpleNamespace(success=lambda *_: None)
    m.kernel = SimpleNamespace(
        session=SimpleNamespace(id="fixture", read=lambda _: {}), get_module=lambda _: None
    )
    with patch("uvicorn.run") as run:
        m._start("127.0.0.1", 7314, "fixture-token")
    c = TestClient(run.call_args.args[0])
    for path in ("/api/v1/status", "/api/v1/findings", "/api/v1/receipts"):
        assert c.get(path).status_code == 401
        assert c.get(path, headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert c.get(path, headers={"Authorization": "Bearer fixture-token"}).status_code == 200


def test_audit_numeric_validation_and_remote_auth(monkeypatch):
    from shadow313.api.audit_server import create_app

    # Explicit insecure-local-dev opt-in preserves the loopback validation
    # path; without it (and without a key) loopback alone is denied.
    monkeypatch.setenv("SHADOW313_ALLOW_INSECURE_LOCAL_DEV", "1")
    c = TestClient(create_app(), client=("127.0.0.1", 123))
    for body in ({"distance_km": 0}, {"frequency_ghz": -1}, {"bandwidth_mhz": 0}):
        assert c.post("/api/link-budget", json=body).status_code == 422
    assert c.post("/api/link-budget", json={}).status_code == 200
    remote = TestClient(create_app(), client=("198.51.100.1", 123))
    assert remote.get("/api/audit/chain").status_code in (401, 503)


@pytest.mark.parametrize(
    "endpoint",
    ["https://gateway.example.invalid", "https://gateway.example.invalid/v1"],
)
def test_gateway_url_and_key_without_network(monkeypatch, endpoint):
    from requests import RequestException

    from shadow313.core.ai_engine import AIEngine

    monkeypatch.setenv("AI_GATEWAY_API_KEY", "fixture")
    engine = AIEngine({"backend": "gateway", "endpoint": endpoint})
    with patch(
        "shadow313.core.ai_engine.requests.post",
        side_effect=RequestException("intercepted"),
    ) as send:
        engine.chat("test")
    expected_url = (
        f"{endpoint.rstrip('/')}/chat/completions"
        if endpoint.endswith("/v1")
        else f"{endpoint.rstrip('/')}/v1/chat/completions"
    )
    assert send.call_args.args[0] == expected_url
    assert send.call_args.kwargs["headers"]["Authorization"] == "Bearer fixture"


def test_default_simulation_no_undefined_logger():
    from shadow313.v4.temporal_binding.attack_simulation import run_simulation

    assert isinstance(run_simulation(), dict)


def test_asgi_body_replay_and_streaming_limit():
    """Do not rely on private Request._body caching or framework version behavior."""
    import asyncio

    from shadow313.api.access import _RequestLimits

    async def scenario(chunks, max_bytes):
        messages = iter(chunks)
        sent = []
        received = []

        async def receive():
            return next(messages)

        async def send(message):
            sent.append(message)

        async def endpoint(scope, get_body, send_body):
            received.append(await get_body())
            await send_body({"type": "http.response.start", "status": 200, "headers": []})
            await send_body({"type": "http.response.body", "body": b"ok"})

        app = _RequestLimits(endpoint, max_bytes=max_bytes, per_minute=2)
        await app({"type": "http"}, receive, send)
        return sent, received

    chunks = [
        {"type": "http.request", "body": b"abc", "more_body": True},
        {"type": "http.request", "body": b"def", "more_body": False},
    ]
    sent, received = asyncio.run(scenario(chunks, 6))
    assert sent[0]["status"] == 200 and received[0]["body"] == b"abcdef"
    sent, received = asyncio.run(scenario(chunks, 5))
    assert sent[0]["status"] == 413 and received == []
