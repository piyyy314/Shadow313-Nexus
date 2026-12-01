"""Main API integration tests for the persistent platform event bus."""

from fastapi.testclient import TestClient

from shadow313.api import create_app
from shadow313_platform import event_bus


def test_main_api_event_routes_use_persistent_authenticated_store(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setenv(
        "SHADOW313_EVENT_STORE_PATH",
        str(tmp_path / "main-api-events.sqlite3"),
    )
    monkeypatch.setattr(event_bus, "_default_bus", None)
    client = TestClient(create_app(api_key="main-api-test-key"))
    headers = {"x-api-key": "main-api-test-key"}

    unauthenticated = client.get("/api/events")
    published = client.post(
        "/api/events",
        headers=headers,
        json={
            "event_type": "detection.alert",
            "source": "main-api-test",
            "severity": "HIGH",
            "payload": {"technique_id": "T1059"},
        },
    )
    queried = client.get("/api/events", headers=headers)
    stats = client.get("/api/events/stats", headers=headers)
    coverage = client.get("/api/attck/coverage", headers=headers)

    assert unauthenticated.status_code == 401
    assert published.status_code == 200
    assert published.json()["persisted"] is True
    assert queried.status_code == 200
    assert queried.json()["storage"] == "sqlite"
    assert queried.json()["count"] == 1
    assert stats.status_code == 200
    assert stats.json()["total_events"] == 1
    assert coverage.status_code == 200
    assert coverage.json()["status"] == "unavailable"
    assert coverage.json()["overall_pct"] is None


def test_main_api_event_routes_are_disabled_without_an_api_key(monkeypatch):
    monkeypatch.delenv("SHADOW313_API_KEY", raising=False)
    client = TestClient(create_app())

    read = client.get("/api/events")
    write = client.post("/api/events", json={"event_type": "test"})

    assert read.status_code == 503
    assert write.status_code == 503


def test_module_entrypoint_uses_integrated_api_factory(monkeypatch):
    import sys

    from shadow313.api import server

    captured = {}
    monkeypatch.setattr(sys, "argv", ["shadow313-api", "--api-key", "module-entrypoint-key"])
    monkeypatch.setattr(
        server.uvicorn,
        "run",
        lambda app, **kwargs: captured.update(app=app, options=kwargs),
    )

    server.main()

    routes = {
        (route.path, method)
        for route in captured["app"].routes
        for method in (getattr(route, "methods", set()) or set())
    }
    assert ("/api/events", "POST") in routes
    assert ("/api/events/stats", "GET") in routes
    assert ("/api/attck/coverage", "GET") in routes
