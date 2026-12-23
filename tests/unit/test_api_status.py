"""API status endpoint reports implemented versus unavailable remote capabilities."""

from fastapi.testclient import TestClient

from shadow313.api.server import create_app


def test_status_distinguishes_local_modules_from_remote_api_capabilities(monkeypatch):
    from shadow313.core.ai_engine import AIEngine
    from shadow313.core.config import Config

    monkeypatch.setattr(
        Config,
        "get",
        lambda self, key, default=None: (
            {"backend": "ollama", "endpoint": "http://localhost:11434"}
            if key == "ai"
            else default
        ),
    )
    monkeypatch.setattr(AIEngine, "is_available", lambda self: True)
    client = TestClient(create_app(api_key="status-test-key"))

    response = client.get("/api/status")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "operational"
    assert body["api_status"] == "online"
    assert body["backend_connected"] is True
    assert body["components"]["api"]["status"] == "online"
    assert body["components"]["ai_backend"]["status"] == "online"
    assert body["modules"]["recon"] is True
    assert body["api_endpoints"]["recon_scan"] == "unavailable"
    assert body["api_endpoints"]["vulnerability_scan"] == "unavailable"
    assert body["api_endpoints"]["detection"] == "available"
    assert body["api_endpoints"]["webshell_scan"] == "available"
    assert body["api_endpoints"]["chat"] == "requires_configured_ai_backend"
    assert body["api_endpoints"]["bind_receipts"] == "disabled_unsigned_api_until_signed_provider"


def test_production_rejects_short_or_placeholder_api_keys(monkeypatch):
    import pytest

    monkeypatch.setenv("SHADOW313_ENV", "production")
    for value in ("short", "replace-with-a-random-api-key"):
        with pytest.raises(RuntimeError, match="at least 32 characters"):
            create_app(api_key=value)

    app = create_app(api_key="a" * 40)
    assert app.title == "Shadow313 NEXUS API"


def test_status_reports_unavailable_ollama_backend_without_falsifying_api_health(monkeypatch):
    from shadow313.core.ai_engine import AIEngine
    from shadow313.core.config import Config

    monkeypatch.setattr(
        Config,
        "get",
        lambda self, key, default=None: (
            {"backend": "ollama", "endpoint": "http://localhost:11434"}
            if key == "ai"
            else default
        ),
    )
    monkeypatch.setattr(AIEngine, "is_available", lambda self: False)
    client = TestClient(create_app(api_key="status-test-key"))

    response = client.get("/api/status")

    assert response.status_code == 200
    body = response.json()
    assert body["api_status"] == "online"
    assert body["components"]["api"]["status"] == "online"
    assert body["components"]["ai_backend"]["status"] == "offline"
