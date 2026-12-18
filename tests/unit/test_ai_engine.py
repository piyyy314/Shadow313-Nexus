"""Unit tests — shadow313.core.ai_engine v4"""
import pytest
from shadow313.core.ai_engine import AIEngine


class TestAIEngineDisabled:
    """Tests that work without any AI backend (disabled mode)."""

    def _make_engine(self, backend="disabled"):
        return AIEngine({"backend": backend, "model": "test", "endpoint": "http://localhost:11434"})

    def test_disabled_chat_returns_stub(self):
        engine = self._make_engine("disabled")
        result = engine.chat("hello")
        assert "disabled" in result.lower() or "AI" in result

    def test_disabled_is_not_available(self):
        engine = self._make_engine("disabled")
        assert engine.is_available() is False

    def test_disabled_list_models_empty(self):
        engine = self._make_engine("disabled")
        assert engine.list_models() == []

    def test_disabled_stream_yields_stub(self):
        engine = self._make_engine("disabled")
        tokens = list(engine.stream("hello"))
        assert len(tokens) > 0
        assert any("disabled" in t.lower() or "AI" in t for t in tokens)

    def test_context_truncation(self):
        """FIX: context should be truncated to avoid exceeding context window."""
        engine = self._make_engine("disabled")
        large_context = {"data": "x" * 20000}
        # Should not raise even with very large context
        result = engine.chat("test", context=large_context)
        assert isinstance(result, str)

    def test_truncate_context_method(self):
        engine = self._make_engine("disabled")
        large = {"key": "v" * 15000}
        truncated = engine._truncate_context(large)
        assert len(truncated) <= engine._MAX_CTX_CHARS + 50  # allow for truncation marker

    def test_unknown_backend_returns_message(self):
        engine = AIEngine({"backend": "unknown_backend"})
        result = engine.chat("hello")
        assert "Unknown" in result or "backend" in result.lower()

    def test_stream_non_ollama_falls_back_to_chat(self):
        """FIX: stream() for non-ollama backends should pass system_prompt correctly."""
        engine = self._make_engine("disabled")
        tokens = list(engine.stream("hello", system_prompt="You are a test assistant."))
        assert len(tokens) > 0

    def test_openai_missing_key_returns_error(self):
        """FIX: OpenAI backend without API key should return error message."""
        import os
        # Ensure no key is set
        old_key = os.environ.pop("OPENAI_API_KEY", None)
        try:
            engine = AIEngine({"backend": "openai", "model": "gpt-4o",
                               "endpoint": "https://api.openai.com", "openai_api_key": ""})
            result = engine.chat("hello")
            assert "error" in result.lower() or "OPENAI_API_KEY" in result
        finally:
            if old_key:
                os.environ["OPENAI_API_KEY"] = old_key


class TestAIEngineConfig:
    def test_config_parsing(self):
        engine = AIEngine({
            "backend":        "ollama",
            "model":          "llama3:8b",
            "endpoint":       "http://localhost:11434",
            "timeout":        60,
            "context_window": 4096,
        })
        assert engine.backend  == "ollama"
        assert engine.model    == "llama3:8b"
        assert engine.timeout  == 60
        assert engine.ctx_win  == 4096

    def test_default_config(self):
        engine = AIEngine({})
        assert engine.backend  == "ollama"
        assert engine.model    == "matarmohamad313/shadow313-nexus:latest"
        assert engine.timeout  == 120
        assert engine.ctx_win  == 8192

    def test_endpoint_trailing_slash_stripped(self):
        engine = AIEngine({"endpoint": "http://localhost:11434/"})
        assert not engine.endpoint.endswith("/")

    def test_gateway_uses_gateway_endpoint_with_default_ollama_config(self, monkeypatch):
        monkeypatch.delenv("AI_GATEWAY_ENDPOINT", raising=False)
        engine = AIEngine({
            "backend": "gateway",
            "endpoint": "http://localhost:11434",
        })
        assert engine.endpoint == "https://ai-gateway.vercel.sh/v1"

    def test_gateway_endpoint_can_be_overridden_by_environment(self, monkeypatch):
        monkeypatch.setenv("AI_GATEWAY_ENDPOINT", "https://gateway.example/v1")
        engine = AIEngine({
            "backend": "gateway",
            "endpoint": "http://ollama:11434",
        })
        assert engine.endpoint == "https://gateway.example/v1"

    def test_gateway_key_does_not_fall_back_to_openai_key(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "openai-secret")
        monkeypatch.delenv("AI_GATEWAY_API_KEY", raising=False)
        engine = AIEngine({"backend": "gateway"})
        assert engine._api_key == ""

    def test_gateway_uses_gateway_key(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "openai-secret")
        monkeypatch.setenv("AI_GATEWAY_API_KEY", "gateway-secret")
        engine = AIEngine({"backend": "gateway"})
        assert engine._api_key == "gateway-secret"

    def test_openai_compatible_backend_sends_selected_key(self, monkeypatch):
        import json
        from shadow313.core import ai_engine

        seen = {}

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def read(self):
                return json.dumps({
                    "choices": [{"message": {"content": "ok"}}],
                }).encode()

        def fake_urlopen(req, timeout):
            seen["authorization"] = req.get_header("Authorization")
            return FakeResponse()

        monkeypatch.setattr(ai_engine.urllib.request, "urlopen", fake_urlopen)
        engine = AIEngine({
            "backend": "gateway",
            "endpoint": "https://gateway.example/v1",
            "gateway_api_key": "gateway-secret",
        })

        assert engine._openai_chat("system", "hello") == "ok"
        assert seen["authorization"] == "Bearer gateway-secret"

def test_cloud_backends_select_their_provider_default_endpoint():
    gateway = AIEngine({"backend": "gateway"})
    openai = AIEngine({"backend": "openai"})

    assert gateway.endpoint == "https://ai-gateway.vercel.sh/v1"
    assert openai.endpoint == "https://api.openai.com/v1"


def test_cloud_backend_replaces_compose_local_ollama_default():
    gateway = AIEngine({
        "backend": "gateway",
        "endpoint": "http://ollama:11434",
    })

    assert gateway.endpoint == "https://ai-gateway.vercel.sh/v1"




def test_ollama_readiness_handles_incomplete_http_body(monkeypatch):
    import http.client
    from shadow313.core import ai_engine

    class IncompleteResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self, size=-1):
            raise http.client.IncompleteRead(b'{"models":', 10)

    monkeypatch.setattr(
        ai_engine.urllib.request, "urlopen", lambda request, timeout: IncompleteResponse()
    )
    engine = AIEngine({"backend": "ollama", "endpoint": "http://ollama:11434", "model": "test"})
    status = engine.availability_status()

    assert status["available"] is False
    assert status["reason"] == "invalid_tags_response"
    assert status["error_type"] == "IncompleteRead"


def test_ollama_chat_maps_wrapped_timeout_to_timeout(monkeypatch):
    import urllib.error
    from shadow313.core import ai_engine

    monkeypatch.setattr(
        ai_engine.urllib.request,
        "urlopen",
        lambda request, timeout: (_ for _ in ()).throw(
            urllib.error.URLError(TimeoutError("timed out"))
        ),
    )
    engine = AIEngine({"backend": "ollama", "endpoint": "http://ollama:11434", "model": "test"})
    engine._resolved_model = "test"

    assert "timed out" in engine._ollama_chat("system", "hello")


def test_ollama_stream_preserves_http_error_status(monkeypatch):
    import urllib.error
    from shadow313.core import ai_engine

    def fail(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 503, "unavailable", hdrs=None, fp=None)

    monkeypatch.setattr(ai_engine.urllib.request, "urlopen", fail)
    engine = AIEngine({"backend": "ollama", "endpoint": "http://ollama:11434", "model": "test"})
    engine._resolved_model = "test"

    assert list(engine._ollama_stream("system", "hello")) == [
        "[AI stream error — Ollama HTTP 503]"
    ]


def test_ollama_stream_maps_wrapped_timeout_to_timeout(monkeypatch):
    import urllib.error
    from shadow313.core import ai_engine

    monkeypatch.setattr(
        ai_engine.urllib.request,
        "urlopen",
        lambda request, timeout: (_ for _ in ()).throw(
            urllib.error.URLError(TimeoutError("timed out"))
        ),
    )
    engine = AIEngine({"backend": "ollama", "endpoint": "http://ollama:11434", "model": "test"})
    engine._resolved_model = "test"

    assert list(engine._ollama_stream("system", "hello")) == [
        "[AI stream error — Ollama generation timed out]"
    ]
