"""Production API startup rejects known placeholder and weak keys."""

import pytest

from shadow313.api.server import create_app


@pytest.mark.parametrize(
    "api_key",
    [
        None,
        "",
        "replace-with-a-random-api-key",
        "change-me",
        "short-key",
        " " * 48,
    ],
)
def test_production_rejects_missing_placeholder_or_short_api_key(monkeypatch, api_key):
    monkeypatch.setenv("SHADOW313_ENV", "production")
    if api_key is None:
        monkeypatch.delenv("SHADOW313_API_KEY", raising=False)
    else:
        monkeypatch.setenv("SHADOW313_API_KEY", api_key)

    with pytest.raises(RuntimeError, match="non-placeholder value"):
        create_app()


def test_production_accepts_randomized_api_key(monkeypatch):
    monkeypatch.setenv("SHADOW313_ENV", "production")
    monkeypatch.setenv("SHADOW313_API_KEY", "a" * 48)

    app = create_app()

    assert app.title == "Shadow313 NEXUS API"


def test_development_keeps_short_test_keys_usable(monkeypatch):
    monkeypatch.setenv("SHADOW313_ENV", "development")
    monkeypatch.delenv("SHADOW313_API_KEY", raising=False)

    app = create_app(api_key="test-key")

    assert app.title == "Shadow313 NEXUS API"

def test_chat_endpoint_runs_ai_in_threadpool_and_returns_configured_response(monkeypatch):
    from fastapi.testclient import TestClient
    from starlette import concurrency

    from shadow313.core import ai_engine
    from shadow313.core.config import Config

    calls = []

    class FakeAIEngine:
        backend = "gateway"
        model = "provider/model"

        def __init__(self, config):
            assert config["backend"] == "gateway"

        def is_available(self):
            return True

        def chat(self, prompt, system_prompt=None, context=None):
            return f"response to {prompt}"

    original_run_in_threadpool = concurrency.run_in_threadpool

    async def track_threadpool(func, *args, **kwargs):
        calls.append(func)
        return await original_run_in_threadpool(func, *args, **kwargs)

    monkeypatch.setattr(ai_engine, "AIEngine", FakeAIEngine)
    monkeypatch.setattr(
        Config,
        "get",
        lambda self, *keys, default=None: {"backend": "gateway"} if keys == ("ai",) else default,
    )
    monkeypatch.setattr(concurrency, "run_in_threadpool", track_threadpool)

    client = TestClient(create_app(api_key="test-api-key"))
    response = client.post(
        "/api/chat",
        headers={"X-API-Key": "test-api-key"},
        json={"prompt": "check this event"},
    )

    assert response.status_code == 200
    assert response.json()["response"] == "response to check this event"
    assert response.json()["backend"] == "gateway"
    assert len(calls) == 1




def test_unsigned_313_bind_api_is_disabled_until_signed_provider_exists(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setenv("SHADOW313_ENV", "development")
    client = TestClient(create_app(api_key="test-api-key"))
    headers = {"X-API-Key": "test-api-key"}

    created = client.post(
        "/api/bind/create",
        headers=headers,
        json={"payload": {"test": "data"}},
    )
    listed = client.get("/api/bind", headers=headers)
    retrieved = client.get("/api/bind/313-API-DOESNOTEXIST", headers=headers)

    assert created.status_code == 503
    assert "Unsigned receipt creation is disabled" in created.json()["detail"]
    assert listed.status_code == 503
    assert retrieved.status_code == 503


def test_313_bind_routes_still_require_api_key(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setenv("SHADOW313_ENV", "development")
    client = TestClient(create_app(api_key="test-api-key"))

    responses = [
        client.post(
            "/api/bind/create",
            json={"payload": {"test": "data"}},
        ),
        client.get("/api/bind"),
        client.get("/api/bind/313-API-EXAMPLE"),
    ]

    assert [response.status_code for response in responses] == [401, 401, 401]


def test_detect_webshell_failure_does_not_expose_raw_exception(monkeypatch):
    from fastapi.testclient import TestClient
    from shadow313.v4.detection.webshell_detector import WebShellDetector

    monkeypatch.setenv("SHADOW313_ENV", "development")

    def fail(self, event):
        raise RuntimeError("private path /srv/secret/config.yml")

    monkeypatch.setattr(WebShellDetector, "score_event", fail)
    client = TestClient(create_app(api_key="test-api-key"))
    response = client.post(
        "/api/detect",
        headers={"X-API-Key": "test-api-key"},
        json={"event": {"type": "test"}, "detectors": ["webshell"]},
    )

    assert response.status_code == 503
    detail = response.json()["detail"]["results"]["webshell"]
    assert detail == {
        "error": "detector_execution_failed",
        "error_type": "RuntimeError",
    }
    assert "/srv/secret/config.yml" not in response.text


def test_detect_lolbin_failure_does_not_expose_raw_exception(monkeypatch):
    from fastapi.testclient import TestClient
    from shadow313.v4.detection.lolbin_detector import LOLBinDetector

    monkeypatch.setenv("SHADOW313_ENV", "development")

    def fail(self, event):
        raise RuntimeError("provider token leaked in exception")

    monkeypatch.setattr(LOLBinDetector, "analyze_event", fail)
    client = TestClient(create_app(api_key="test-api-key"))
    response = client.post(
        "/api/detect",
        headers={"X-API-Key": "test-api-key"},
        json={"event": {"type": "test"}, "detectors": ["lolbin"]},
    )

    assert response.status_code == 503
    detail = response.json()["detail"]["results"]["lolbin"]
    assert detail == {
        "error": "detector_execution_failed",
        "error_type": "RuntimeError",
    }
    assert "provider token leaked" not in response.text



def test_production_never_exposes_openapi_even_with_local_dev_optin(monkeypatch):
    monkeypatch.setenv("SHADOW313_ENV", "production")
    monkeypatch.setenv("SHADOW313_API_KEY", "p" * 48)
    monkeypatch.setenv("SHADOW313_ALLOW_INSECURE_LOCAL_DEV", "1")

    app = create_app()

    assert app.docs_url is None
    assert app.redoc_url is None
    assert app.openapi_url is None


def test_development_openapi_requires_explicit_optin_and_api_key(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setenv("SHADOW313_ENV", "development")
    monkeypatch.delenv("SHADOW313_API_KEY", raising=False)
    monkeypatch.delenv("SHADOW313_ALLOW_INSECURE_LOCAL_DEV", raising=False)

    disabled_app = create_app(api_key="test-key")
    disabled_paths = {route.path for route in disabled_app.routes}
    assert "/api/docs" not in disabled_paths
    assert "/api/openapi.json" not in disabled_paths
    assert disabled_app.docs_url is None
    assert disabled_app.openapi_url is None

    monkeypatch.setenv("SHADOW313_ALLOW_INSECURE_LOCAL_DEV", "1")
    app = create_app(api_key="test-key")
    paths = {route.path for route in app.routes}
    assert {"/api/docs", "/api/redoc", "/api/openapi.json"} <= paths
    # FastAPI's built-in unauthenticated docs remain disabled; these are
    # explicit routes protected by the same configured API-key dependency.
    assert app.docs_url is None
    assert app.redoc_url is None
    assert app.openapi_url is None

    client = TestClient(app)
    assert client.get("/api/openapi.json").status_code == 401
    response = client.get("/api/openapi.json", headers={"X-API-Key": "test-key"})
    assert response.status_code == 200
    assert response.json()["info"]["title"] == "Shadow313 NEXUS API"
