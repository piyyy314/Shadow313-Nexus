"""Ollama endpoint and exact model-tag resolution tests."""

import json
import urllib.error
import urllib.request

from shadow313.core.ai_engine import AIEngine

MODEL = "matarmohamad313/shadow313-nexus:latest"


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.payload


def make_engine(model=MODEL):
    return AIEngine(
        {
            "backend": "ollama",
            "endpoint": "http://host.docker.internal:11434",
            "model": model,
            "timeout": 10,
        }
    )


def test_endpoint_unavailable_is_distinct(monkeypatch):
    def fail(*_args, **_kwargs):
        raise urllib.error.URLError(ConnectionRefusedError("refused"))

    monkeypatch.setattr(urllib.request, "urlopen", fail)
    result = make_engine().availability_status()

    assert result["available"] is False
    assert result["reason"] == "endpoint_unavailable"


def test_endpoint_timeout_is_distinct(monkeypatch):
    def fail(*_args, **_kwargs):
        raise TimeoutError("timeout")

    monkeypatch.setattr(urllib.request, "urlopen", fail)
    result = make_engine().availability_status()

    assert result["available"] is False
    assert result["reason"] == "endpoint_timeout"


def test_model_missing_is_distinct_from_endpoint_failure(monkeypatch):
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_args, **_kwargs: FakeResponse(
            {"models": [{"name": "other-model:latest"}]}
        ),
    )
    result = make_engine().availability_status()

    assert result["available"] is False
    assert result["reason"] == "model_unavailable"
    assert result["configured_model"] == MODEL


def test_unqualified_model_resolves_to_exact_latest_tag(monkeypatch):
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_args, **_kwargs: FakeResponse({"models": [{"name": MODEL}]}),
    )
    result = make_engine("matarmohamad313/shadow313-nexus").availability_status()

    assert result["available"] is True
    assert result["resolved_model"] == MODEL


def test_generation_uses_resolved_model_tag(monkeypatch):
    requests = []

    def fake_urlopen(request, timeout=0):
        if request.full_url.endswith("/api/tags"):
            return FakeResponse({"models": [{"name": MODEL}]})
        if request.full_url.endswith("/api/chat"):
            requests.append(json.loads(request.data.decode("utf-8")))
            return FakeResponse(
                {"message": {"content": "Shadow313 mock response"}}
            )
        raise AssertionError(f"Unexpected Ollama route: {request.full_url}")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    engine = make_engine("matarmohamad313/shadow313-nexus")

    status = engine.availability_status()
    answer = engine.chat("test prompt", system_prompt="test")

    assert status["resolved_model"] == MODEL
    assert answer == "Shadow313 mock response"
    assert requests[0]["model"] == MODEL
