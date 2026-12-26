"""Fail-closed auth defaults (Oct deep-scan 9.1 / Drive review 2026-12-18).

Unset SHADOW313_ENV is production-like; development alone grants nothing;
unauthenticated access requires the explicit
SHADOW313_ALLOW_INSECURE_LOCAL_DEV opt-in plus a loopback client, and
never bypasses a configured key.
"""

import pytest
from fastapi.testclient import TestClient

STRONG_KEY = "k" * 48


@pytest.fixture(autouse=True)
def _clean_auth_env(monkeypatch):
    monkeypatch.delenv("SHADOW313_API_KEY", raising=False)
    monkeypatch.delenv("SHADOW313_ALLOW_INSECURE_LOCAL_DEV", raising=False)
    monkeypatch.delenv("SHADOW313_EVENT_BUS_API_KEY", raising=False)


def test_unset_env_defaults_to_production_key_validation(monkeypatch):
    from shadow313.api.server import create_app

    monkeypatch.delenv("SHADOW313_ENV", raising=False)
    with pytest.raises(RuntimeError, match="SHADOW313_API_KEY"):
        create_app()
    with pytest.raises(RuntimeError, match="SHADOW313_API_KEY"):
        create_app(api_key="short-key")
    app = create_app(api_key=STRONG_KEY)
    assert app.title == "Shadow313 NEXUS API"


def test_no_key_configured_rejects_everyone_even_loopback(monkeypatch):
    from shadow313.api.audit_server import create_app

    monkeypatch.setenv("SHADOW313_ENV", "development")
    local = TestClient(create_app(), client=("127.0.0.1", 123))
    # Any-key-from-localhost was the old bypass; now denied without opt-in.
    assert local.get("/api/audit/chain").status_code == 503
    assert (
        local.get("/api/audit/chain", headers={"x-api-key": "anything"}).status_code
        == 503
    )
    assert local.post("/api/link-budget", json={}).status_code == 503


def test_development_env_alone_grants_nothing(monkeypatch):
    from shadow313.api import create_app

    monkeypatch.setenv("SHADOW313_ENV", "development")
    client = TestClient(create_app(), client=("127.0.0.1", 123))
    assert client.get("/api/modules").status_code == 503
    assert client.post("/api/events", json={"event_type": "x"}).status_code == 503
    # Public read-only surface stays public.
    assert client.get("/health").status_code == 200
    assert client.get("/api/status").status_code == 200


def test_explicit_dev_opt_in_allows_loopback_only(monkeypatch):
    from shadow313.api.audit_server import create_app

    monkeypatch.setenv("SHADOW313_ENV", "development")
    monkeypatch.setenv("SHADOW313_ALLOW_INSECURE_LOCAL_DEV", "1")
    local = TestClient(create_app(), client=("127.0.0.1", 123))
    assert local.post("/api/link-budget", json={}).status_code == 200
    remote = TestClient(create_app(), client=("198.51.100.1", 123))
    assert remote.post("/api/link-budget", json={}).status_code == 503


def test_opt_in_never_bypasses_configured_key(monkeypatch):
    from shadow313.api.server import create_app

    monkeypatch.setenv("SHADOW313_ENV", "development")
    monkeypatch.setenv("SHADOW313_ALLOW_INSECURE_LOCAL_DEV", "1")
    client = TestClient(create_app(api_key=STRONG_KEY), client=("127.0.0.1", 123))
    assert client.get("/api/modules").status_code == 401
    assert (
        client.get("/api/modules", headers={"X-API-Key": "wrong"}).status_code == 401
    )
    assert (
        client.get("/api/modules", headers={"X-API-Key": STRONG_KEY}).status_code
        == 200
    )


def test_authenticated_read_write_still_work(monkeypatch):
    from shadow313.api import create_app

    monkeypatch.setenv("SHADOW313_ENV", "production")
    client = TestClient(create_app(api_key=STRONG_KEY))
    headers = {"X-API-Key": STRONG_KEY}
    assert client.get("/api/modules", headers=headers).status_code == 200
    assert client.get("/api/modules").status_code == 401
    publish = client.post(
        "/api/events",
        headers=headers,
        json={"event_type": "auth-test", "severity": "INFO", "payload": {}},
    )
    assert publish.status_code == 200
    assert client.post("/api/events", json={"event_type": "x"}).status_code == 401


def test_docs_disabled_without_dev_opt_in(monkeypatch):
    from shadow313.api.server import create_app

    monkeypatch.setenv("SHADOW313_ENV", "production")
    client = TestClient(create_app(api_key=STRONG_KEY))
    assert client.get("/api/docs").status_code == 404
    assert client.get("/api/openapi.json").status_code == 404

    monkeypatch.setenv("SHADOW313_ENV", "development")
    monkeypatch.setenv("SHADOW313_ALLOW_INSECURE_LOCAL_DEV", "1")
    dev_client = TestClient(create_app(api_key=STRONG_KEY))
    assert dev_client.get("/api/openapi.json").status_code == 200


def test_legacy_event_bus_publish_requires_key(monkeypatch):
    from shadow313_platform.event_bus import EventPublisher

    publisher = EventPublisher()
    client = TestClient(publisher.build_app())
    # No key configured: publish/read/stats disabled, health public.
    assert client.post("/api/events/publish", json={}).status_code == 503
    assert client.get("/api/events").status_code == 503
    assert client.get("/api/events/stats").status_code == 503
    assert client.get("/api/health").status_code == 200
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404

    monkeypatch.setenv("SHADOW313_EVENT_BUS_API_KEY", STRONG_KEY)
    assert client.post("/api/events/publish", json={}).status_code == 401
    assert (
        client.post(
            "/api/events/publish",
            json={"event_type": "auth-test"},
            headers={"x-api-key": "wrong"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/events/publish",
            json={"event_type": "auth-test"},
            headers={"x-api-key": STRONG_KEY},
        ).status_code
        == 200
    )


def test_short_jwt_secret_is_rejected(monkeypatch):
    import importlib

    monkeypatch.setenv("SHADOW313_JWT_SECRET", "too-short")
    from shadow313.api import middleware

    with pytest.raises(RuntimeError, match="at least 32 bytes"):
        importlib.reload(middleware)

    monkeypatch.setenv("SHADOW313_JWT_SECRET", "s" * 48)
    importlib.reload(middleware)


def test_jwt_tokens_require_signed_hs256_and_standard_claims(monkeypatch):
    import importlib
    from datetime import timedelta

    monkeypatch.setenv("SHADOW313_JWT_SECRET", "test-secret-for-pyjwt-2.15.1-tests")
    from shadow313.api import middleware

    importlib.reload(middleware)
    token = middleware.create_access_token(
        "analyst", scopes=["read"], expires_delta=timedelta(minutes=5)
    )
    payload = middleware.decode_token(token)
    assert payload["sub"] == "analyst"
    assert payload["iss"] == "shadow313-nexus"
    assert payload["jti"]

    import jwt
    from fastapi import HTTPException

    unsigned = jwt.encode(
        {"sub": "analyst", "iss": "shadow313-nexus", "jti": "x", "exp": 9999999999},
        key="",
        algorithm="none",
    )
    with pytest.raises(HTTPException):
        middleware.decode_token(unsigned)

    incomplete = jwt.encode(
        {"sub": "analyst", "iss": "shadow313-nexus"},
        key="test-secret-for-pyjwt-2.15.1-tests",
        algorithm="HS256",
    )
    with pytest.raises(HTTPException):
        middleware.decode_token(incomplete)


def test_middleware_get_current_user_fails_closed(monkeypatch):
    monkeypatch.setenv("SHADOW313_JWT_SECRET", "test-secret-for-middleware-tests")
    monkeypatch.delenv("SHADOW313_ENV", raising=False)
    from fastapi import HTTPException

    from shadow313.api import middleware

    # No auth, no key, no opt-in: rejected even though env is unset.
    with pytest.raises(HTTPException) as exc:
        middleware.get_current_user(authorization=None, x_api_key=None)
    assert exc.value.status_code == 401
    # Arbitrary key with none configured: rejected (was read+write bypass).
    with pytest.raises(HTTPException) as exc:
        middleware.get_current_user(authorization=None, x_api_key="anything")
    assert exc.value.status_code == 503

    # Explicit opt-in restores the documented local-dev behaviour.
    monkeypatch.setenv("SHADOW313_ALLOW_INSECURE_LOCAL_DEV", "1")
    anon = middleware.get_current_user(authorization=None, x_api_key=None)
    assert anon["scopes"] == ["read"]
    keyed = middleware.get_current_user(authorization=None, x_api_key="dev-key")
    assert keyed["scopes"] == ["read", "write"]

    # Configured key: opt-in does not bypass it; wrong key rejected.
    monkeypatch.setenv("SHADOW313_API_KEY", STRONG_KEY)
    with pytest.raises(HTTPException) as exc:
        middleware.get_current_user(authorization=None, x_api_key="wrong")
    assert exc.value.status_code == 401
    ok = middleware.get_current_user(authorization=None, x_api_key=STRONG_KEY)
    assert ok["auth_method"] == "api_key"
