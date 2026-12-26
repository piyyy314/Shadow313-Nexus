"""AI request/response protocol tests for the core engine, fully offline."""

import json
from unittest.mock import Mock

import pytest
import requests

import shadow313.core.ai_engine as _MODULE

AIEngine = _MODULE.AIEngine


class FakeResponse:
    def __init__(self, payload=None, body=None, status_code=200):
        self.payload = payload
        self.body = body
        self.status_code = status_code

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def json(self):
        if self.body is not None:
            return json.loads(self.body)
        return self.payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def iter_lines(self):
        if self.body is None:
            return iter(())
        return iter(self.body.splitlines())


@pytest.mark.parametrize(
    "endpoint",
    [
        "file:///etc/passwd",
        "ftp://example.invalid",
        "http://169.254.169.254/latest",
        "http://169.254.170.2/credentials",
        "http://metadata.google.internal",
        "http://100.100.100.200",
        "http://169.254.20.30",
        "http://[fd00::1]",
    ],
)
def test_reserved_endpoints_and_non_http_schemes_are_rejected(endpoint):
    with pytest.raises(ValueError):
        AIEngine({"endpoint": endpoint})


@pytest.mark.parametrize("backend", ["openai", "gateway"])
@pytest.mark.parametrize(
    "endpoint",
    [
        "http://10.0.0.8/v1",
        "http://127.0.0.1:8080/v1",
        "http://2130706433/v1",
        "http://4294967296/v1",
        "http://0177.0.0.1/v1",
        "http://0x7f000001/v1",
        "http://127.1/v1",
        "http://192.168.1.20/v1",
        "http://[::1]/v1",
        "http://localhost:8080/v1",
        "http://gateway.local/v1",
    ],
)
def test_cloud_backends_reject_private_or_local_endpoints(backend, endpoint):
    with pytest.raises(ValueError):
        AIEngine({"backend": backend, "endpoint": endpoint})


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("timeout", 0),
        ("timeout", -1),
        ("timeout", 3601),
        ("timeout", "not-a-number"),
        ("context_window", 0),
        ("context_window", -1),
        ("context_window", 1_000_001),
        ("context_window", "not-a-number"),
    ],
)
def test_invalid_inference_limits_are_rejected(key, value):
    with pytest.raises(ValueError):
        AIEngine({key: value})


@pytest.mark.parametrize(
    "endpoint",
    ["https://gateway.example/v1?token=x", "https://gateway.example/v1#fragment"],
)
def test_endpoint_query_and_fragment_are_rejected(endpoint):
    with pytest.raises(ValueError, match="query string or fragment"):
        AIEngine({"backend": "gateway", "endpoint": endpoint})


def test_ollama_can_use_private_network_endpoints():
    engine = AIEngine({"backend": "ollama", "endpoint": "http://192.168.1.20:11434"})
    assert engine.endpoint == "http://192.168.1.20:11434"


def test_hex_looking_dns_hostname_is_not_treated_as_numeric_ipv4():
    endpoint = "https://face.cafe/v1"
    engine = AIEngine({"backend": "gateway", "endpoint": endpoint})
    assert engine.endpoint == endpoint


def test_empty_model_is_rejected():
    with pytest.raises(ValueError, match="model"):
        AIEngine({"model": "   "})


def test_ollama_chat_serializes_system_context_and_options(monkeypatch):
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen.update(kwargs)
        return FakeResponse({"message": {"content": "  answer  "}})

    monkeypatch.setattr(_MODULE.requests, "post", fake_post)
    engine = AIEngine(
        {
            "endpoint": "http://localhost:11434/",
            "model": "test-model",
            "timeout": "7",
            "context_window": "1024",
        }
    )
    result = engine.chat("question", system_prompt="custom", context={"count": 2})
    assert result == "answer"
    payload = seen["json"]
    assert seen["url"] == "http://localhost:11434/api/chat"
    assert seen["timeout"] == 7
    assert seen["allow_redirects"] is False
    assert payload["model"] == "test-model"
    assert payload["stream"] is False
    assert payload["options"] == {"num_ctx": 1024}
    assert payload["messages"][0] == {"role": "system", "content": "custom"}
    assert payload["messages"][1]["content"] == 'Context:\n{\n  "count": 2\n}\n\nquestion'


def test_ollama_connection_and_json_errors_return_messages(monkeypatch):
    monkeypatch.setattr(
        _MODULE.requests,
        "post",
        Mock(side_effect=requests.ConnectionError("offline")),
    )
    assert "AI error" in AIEngine({}).chat("question")

    monkeypatch.setattr(
        _MODULE.requests,
        "post",
        lambda *args, **kwargs: FakeResponse(body=b"not-json"),
    )
    assert "AI error" in AIEngine({}).chat("question")


def test_stream_ignores_blank_and_malformed_chunks_and_stops_at_done(monkeypatch):
    body = (
        b'\nnot-json\n{"message":{"content":"hello "}}\n'
        b'{"message":{"content":"world"},"done":true}\n'
        b'{"message":{"content":"must not appear"}}\n'
    )
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen.update(kwargs)
        return FakeResponse(body=body)

    monkeypatch.setattr(_MODULE.requests, "post", fake_post)
    assert list(AIEngine({}).stream("question", "system")) == ["hello ", "world"]
    assert seen["json"]["stream"] is True
    assert seen["json"]["messages"][0]["content"] == "system"
    assert seen["stream"] is True
    assert seen["allow_redirects"] is False


def test_stream_connection_error_yields_error_token(monkeypatch):
    monkeypatch.setattr(
        _MODULE.requests,
        "post",
        Mock(side_effect=requests.ConnectionError("offline")),
    )
    assert list(AIEngine({}).stream("question")) == ["[AI stream error: connection failed]"]


def test_openai_compatible_payload_and_nonollama_stream_fallback(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-local-key")
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen.update(kwargs)
        return FakeResponse({"choices": [{"message": {"content": " result "}}]})

    monkeypatch.setattr(_MODULE.requests, "post", fake_post)
    engine = AIEngine(
        {"backend": "openai", "endpoint": "https://example.invalid", "context_window": 512}
    )
    assert list(engine.stream("question", "system")) == ["result"]
    assert seen["url"] == "https://example.invalid/v1/chat/completions"
    assert seen["headers"]["Authorization"] == "Bearer synthetic-local-key"
    assert seen["json"]["max_tokens"] == 512
    assert seen["json"]["messages"] == [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "question"},
    ]
    assert seen["allow_redirects"] is False


def test_disabled_and_missing_api_key_never_make_requests(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    get = Mock(side_effect=AssertionError("unexpected GET"))
    post = Mock(side_effect=AssertionError("unexpected POST"))
    monkeypatch.setattr(_MODULE.requests, "get", get)
    monkeypatch.setattr(_MODULE.requests, "post", post)
    disabled = AIEngine({"backend": "disabled"})
    assert "disabled" in disabled.chat("question")
    assert disabled.is_available() is False
    assert disabled.list_models() == []
    assert "configure the selected provider API key" in AIEngine(
        {"backend": "openai"}
    ).chat("question")
    get.assert_not_called()
    post.assert_not_called()


def test_model_listing_and_availability_have_bounded_probe_timeouts(monkeypatch):
    get = Mock(
        side_effect=[
            FakeResponse(body=b"{}"),
            FakeResponse({"models": [{"name": "one"}, {"name": "two"}]}),
            requests.ConnectionError("offline"),
            requests.ConnectionError("offline"),
        ]
    )
    monkeypatch.setattr(_MODULE.requests, "get", get)
    engine = AIEngine({})
    assert engine.is_available() is True
    assert engine.list_models() == ["one", "two"]
    assert engine.is_available() is False
    assert engine.list_models() == []
    assert [call.kwargs["timeout"] for call in get.call_args_list] == [5, 10, 5, 10]
    assert all(call.kwargs["allow_redirects"] is False for call in get.call_args_list)

def test_gateway_backend_requires_explicit_https_endpoint(monkeypatch):
    from shadow313.core.ai_engine import AIEngine

    monkeypatch.delenv("AI_GATEWAY_ENDPOINT", raising=False)
    with pytest.raises(ValueError):
        AIEngine({"backend": "gateway"})
    with pytest.raises(ValueError):
        AIEngine(
            {
                "backend": "gateway",
                "endpoint": "http://gateway.example.invalid/v1",
            }
        )
    engine = AIEngine(
        {
            "backend": "gateway",
            "endpoint": "https://gateway.example.invalid/v1",
        }
    )
    assert engine.endpoint == "https://gateway.example.invalid/v1"
