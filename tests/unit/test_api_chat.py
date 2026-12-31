"""Authenticated AI chat API tests; provider calls stay mocked and offline."""

from fastapi.testclient import TestClient

from shadow313.api.server import create_app


def test_chat_endpoint_authenticates_and_uses_configured_gateway(monkeypatch, tmp_path):
    from shadow313.core import ai_engine

    captured = {}

    class FakeAIEngine:
        def __init__(self, config):
            captured["config"] = config
            self.backend = config["backend"]
            self.model = config["model"]

        def is_available(self):
            return True

        def chat(self, prompt, system_prompt=None, context=None):
            captured["request"] = (prompt, system_prompt, context)
            return "Mocked defensive analysis"

    monkeypatch.setattr(ai_engine, "AIEngine", FakeAIEngine)
    monkeypatch.setenv("SHADOW313_AI_BACKEND", "gateway")
    monkeypatch.setenv("SHADOW313_AI_MODEL", "provider/model-name")
    monkeypatch.setenv("SHADOW313_AI_ENDPOINT", "https://ai-gateway.example.invalid/v1")
    # Keep the test independent of the runner's home-directory permissions
    # and never create or reuse a developer's persistent SOC database.
    tmp_path.chmod(0o700)
    monkeypatch.setenv("SHIAATOALI_DB_PATH", str(tmp_path / "shiatoali.sqlite3"))

    client = TestClient(create_app(api_key="chat-test-key"))
    payload = {
        "prompt": "Summarize these defensive alerts",
        "system_prompt": "Be concise",
        "context": {"alert_count": 2},
    }

    denied = client.post("/api/chat", json=payload)
    assert denied.status_code == 401

    response = client.post(
        "/api/chat",
        headers={"X-API-Key": "chat-test-key"},
        json=payload,
    )

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "backend": "gateway",
        "model": "provider/model-name",
        "response": "Mocked defensive analysis",
    }
    assert captured["config"]["endpoint"] == "https://ai-gateway.example.invalid/v1"
    assert captured["request"] == (
        payload["prompt"],
        payload["system_prompt"],
        payload["context"],
    )


def test_chat_endpoint_returns_service_unavailable_when_ai_is_disabled(monkeypatch, tmp_path):
    monkeypatch.setenv("SHADOW313_AI_BACKEND", "disabled")
    # Keep app construction isolated from runner-level home permissions.
    tmp_path.chmod(0o700)
    monkeypatch.setenv("SHIAATOALI_DB_PATH", str(tmp_path / "shiatoali.sqlite3"))
    client = TestClient(create_app(api_key="chat-test-key"))

    response = client.post(
        "/api/chat",
        headers={"X-API-Key": "chat-test-key"},
        json={"prompt": "Analyze this alert"},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "AI backend is disabled"

def test_chat_endpoint_routes_real_ai_engine_through_cloudflare(monkeypatch, tmp_path):
    import json
    from io import BytesIO

    from shadow313.core import ai_engine, config as config_module

    monkeypatch.setattr(config_module.Config, "CONFIG_PATH", tmp_path / "config.yaml")
    monkeypatch.setenv("SHADOW313_AI_BACKEND", "gateway")
    monkeypatch.setenv("SHADOW313_AI_MODEL", "local-model-should-be-overridden")
    monkeypatch.delenv("SHADOW313_AI_ENDPOINT", raising=False)
    monkeypatch.setenv("CF_ACCOUNT_ID", "account-id")
    monkeypatch.setenv("CF_AI_GATEWAY_ID", "shadow313")
    monkeypatch.setenv("CF_AI_GATEWAY_API_TOKEN", "synthetic-cloudflare-token")
    monkeypatch.setenv("CF_AI_GATEWAY_MODEL", "openai/gpt-4o-mini")
    monkeypatch.delenv("AI_GATEWAY_ENDPOINT", raising=False)
    monkeypatch.delenv("CF_AI_GATEWAY_ENDPOINT", raising=False)

    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["authorization"] = request.get_header("Authorization")
        captured["gateway_id"] = request.get_header("Cf-aig-gateway-id")
        captured["payload"] = json.loads(request.data)
        return BytesIO(
            b'{"choices":[{"message":{"content":"Cloudflare routed response"}}]}'
        )

    monkeypatch.setattr(ai_engine.urllib.request, "urlopen", fake_urlopen)
    tmp_path.chmod(0o700)
    monkeypatch.setenv("SHIAATOALI_DB_PATH", str(tmp_path / "shiatoali.sqlite3"))
    client = TestClient(create_app(api_key="chat-test-key"))

    response = client.post(
        "/api/chat",
        headers={"X-API-Key": "chat-test-key"},
        json={"prompt": "Analyze this defensive alert"},
    )

    assert response.status_code == 200
    assert response.json()["backend"] == "gateway"
    assert response.json()["model"] == "openai/gpt-4o-mini"
    assert response.json()["response"] == "Cloudflare routed response"
    assert captured["url"] == (
        "https://api.cloudflare.com/client/v4/accounts/account-id/ai/v1/chat/completions"
    )
    assert captured["authorization"] == "Bearer synthetic-cloudflare-token"
    assert captured["gateway_id"] == "shadow313"
    assert captured["payload"]["model"] == "openai/gpt-4o-mini"
