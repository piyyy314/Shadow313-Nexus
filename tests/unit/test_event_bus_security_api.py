"""Regression tests for authenticated persistent event-bus routes."""

from fastapi.testclient import TestClient

from shadow313_platform.event_bus_security import SecureEventPublisher


def test_event_bus_auth_dependency_reads_api_key_header(tmp_path, monkeypatch):
    monkeypatch.setenv("SHADOW313_EVENT_BUS_API_KEY", "k" * 32)
    publisher = SecureEventPublisher(tmp_path / "events.sqlite3")
    client = TestClient(publisher.build_app())

    missing = client.get("/api/events")
    invalid = client.get("/api/events", headers={"x-api-key": "wrong"})
    valid = client.get("/api/events", headers={"x-api-key": "k" * 32})

    assert missing.status_code == 401
    assert invalid.status_code == 401
    assert valid.status_code == 200
    assert valid.json() == {"events": [], "count": 0}


def test_event_bus_routes_return_unavailable_without_configured_key(
    tmp_path,
    monkeypatch,
):
    monkeypatch.delenv("SHADOW313_EVENT_BUS_API_KEY", raising=False)
    publisher = SecureEventPublisher(tmp_path / "events.sqlite3")
    client = TestClient(publisher.build_app())

    response = client.get("/api/events", headers={"x-api-key": "anything"})

    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]


def test_event_bus_publish_persists_with_valid_api_key(tmp_path, monkeypatch):
    monkeypatch.setenv("SHADOW313_EVENT_BUS_API_KEY", "k" * 32)
    publisher = SecureEventPublisher(tmp_path / "events.sqlite3")
    client = TestClient(publisher.build_app())

    response = client.post(
        "/api/events/publish",
        headers={"x-api-key": "k" * 32},
        json={
            "event_type": "detection.alert",
            "source": "unit-test",
            "severity": "HIGH",
            "payload": {"technique_id": "T1059"},
        },
    )

    assert response.status_code == 200
    assert response.json()["persisted"] is True
    assert len(publisher._store) == 1
