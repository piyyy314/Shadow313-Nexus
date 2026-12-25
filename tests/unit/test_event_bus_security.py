"""Tests for durable event persistence and API authentication."""

import os
import stat

from fastapi.testclient import TestClient

from shadow313_platform import event_bus
from shadow313_platform.event_bus import PlatformEvent
from shadow313_platform.event_bus_security import (
    DEFAULT_DB_PATH,
    SQLiteEventStore,
    SecureEventPublisher,
)


def test_sqlite_event_store_persists_and_filters(tmp_path):
    db_path = tmp_path / "events.sqlite3"
    store = SQLiteEventStore(db_path, max_events=10)
    event = PlatformEvent(
        event_type="detection.alert",
        source="unit-test",
        severity="HIGH",
        payload={"technique_id": "T1059"},
    )

    store.append(event)
    reopened = SQLiteEventStore(db_path, max_events=10)

    assert len(reopened) == 1
    assert reopened.get_by_type("detection.alert")[0].event_id == event.event_id
    assert reopened.get_by_severity("HIGH")[0].payload["technique_id"] == "T1059"


def test_sqlite_event_store_deduplicates_and_bounds_retention(tmp_path):
    store = SQLiteEventStore(tmp_path / "events.sqlite3", max_events=2)
    first = PlatformEvent(event_type="one")
    second = PlatformEvent(event_type="two")
    third = PlatformEvent(event_type="three")

    store.append(first)
    store.append(first)
    store.append(second)
    for _ in range(10):
        store.append(second)
    store.append(third)

    assert len(store) == 2
    assert [event.event_type for event in store.get_all()] == ["two", "three"]


def test_event_bus_package_uses_persistent_publisher():
    assert event_bus.EventPublisher is SecureEventPublisher
    assert event_bus.EventStore is SQLiteEventStore


def test_event_api_requires_key_and_persists_events(tmp_path, monkeypatch):
    monkeypatch.setenv("SHADOW313_EVENT_BUS_API_KEY", "unit-test-api-key")
    publisher = SecureEventPublisher(tmp_path / "events.sqlite3")
    client = TestClient(publisher.build_app())

    health = client.get("/api/health")
    unauthenticated = client.get("/api/events")
    published = client.post(
        "/api/events/publish",
        headers={"x-api-key": "unit-test-api-key"},
        json={
            "event_type": "detection.alert",
            "source": "unit-test",
            "severity": "HIGH",
            "payload": {"technique_id": "T1059"},
        },
    )
    queried = client.get(
        "/api/events",
        headers={"x-api-key": "unit-test-api-key"},
    )
    stats = client.get(
        "/api/events/stats",
        headers={"x-api-key": "unit-test-api-key"},
    )

    assert health.status_code == 200
    assert unauthenticated.status_code == 401
    assert published.status_code == 200
    assert published.json()["persisted"] is True
    assert queried.status_code == 200
    assert queried.json()["count"] == 1
    assert stats.status_code == 200
    assert stats.json()["total_events"] == 1


def test_event_api_disables_data_routes_without_key(tmp_path, monkeypatch):
    monkeypatch.delenv("SHADOW313_EVENT_BUS_API_KEY", raising=False)
    publisher = SecureEventPublisher(tmp_path / "events.sqlite3")
    client = TestClient(publisher.build_app())

    response = client.get("/api/events")

    assert response.status_code == 503
    assert "not configured" in response.json()["detail"].lower()


def test_event_api_rejects_invalid_severity_and_oversized_payload(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setenv("SHADOW313_EVENT_BUS_API_KEY", "unit-test-api-key")
    publisher = SecureEventPublisher(tmp_path / "events.sqlite3")
    client = TestClient(publisher.build_app())
    headers = {"x-api-key": "unit-test-api-key"}

    invalid_severity = client.post(
        "/api/events/publish",
        headers=headers,
        json={"severity": "PANIC", "payload": {}},
    )
    oversized = client.post(
        "/api/events/publish",
        headers=headers,
        json={"payload": {"sample": "x" * (65 * 1024)}},
    )
    oversized_unauthenticated = client.post(
        "/api/events/publish",
        content=b"x" * (65 * 1024),
    )

    assert invalid_severity.status_code == 422
    assert oversized.status_code == 413
    assert oversized_unauthenticated.status_code == 413


def test_secure_event_publisher_uses_sql_queries_and_aggregate_stats(
    tmp_path, monkeypatch
):
    publisher = SecureEventPublisher(tmp_path / "events.sqlite3")
    publisher.publish(PlatformEvent(event_type="alpha", severity="HIGH"))
    publisher.publish(PlatformEvent(event_type="beta", severity="INFO"))

    def unexpected_full_read():
        raise AssertionError(
            "queries and statistics must not decode the full event store"
        )

    monkeypatch.setattr(publisher._store, "get_all", unexpected_full_read)
    assert [
        event.event_type
        for event in publisher.get_events(event_type="alpha", limit=1)
    ] == ["alpha"]
    stats = publisher.stats()
    assert stats["total_events"] == 2
    assert stats["by_severity"] == {"HIGH": 1, "INFO": 1}
    assert stats["by_type"] == {"alpha": 1, "beta": 1}


def test_secure_event_publisher_does_not_construct_an_unused_default_store(
    tmp_path, monkeypatch
):
    def unexpected_default_store(*args, **kwargs):
        raise AssertionError(
            "explicit event-store injection must avoid the default path"
        )

    monkeypatch.setattr(event_bus, "EventStore", unexpected_default_store)
    publisher = SecureEventPublisher(tmp_path / "configured.sqlite3")
    assert publisher._store.path == (tmp_path / "configured.sqlite3").resolve()


def test_event_api_rejects_unknown_fields_and_invalid_query_values(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("SHADOW313_EVENT_BUS_API_KEY", "event-test-key")
    publisher = SecureEventPublisher(tmp_path / "event-validation.sqlite3")
    client = TestClient(publisher.build_app())
    headers = {"x-api-key": "event-test-key"}

    unknown = client.post(
        "/api/events/publish",
        headers=headers,
        json={"event_type": "test", "unexpected": True},
    )
    bad_severity = client.get("/api/events?severity=SEVERE", headers=headers)
    long_event_type = client.get(
        "/api/events?event_type=" + ("x" * 129),
        headers=headers,
    )

    assert unknown.status_code == 422
    assert bad_severity.status_code == 422
    assert long_event_type.status_code == 422


def test_sqlite_event_store_uses_private_files_and_bounded_retention(tmp_path):
    database = tmp_path / "events.sqlite3"
    database.write_text("", encoding="utf-8")
    database.chmod(0o644)
    store = SQLiteEventStore(database, max_events=3)

    if os.name == "posix":
        assert stat.S_IMODE(database.stat().st_mode) == 0o600
    for index in range(10):
        store.append(PlatformEvent(event_type=f"event.{index}"))

    events = store.get_all()
    assert len(events) == 3
    assert [event.event_type for event in events] == ["event.7", "event.8", "event.9"]


def test_default_event_store_path_is_resolved_only_when_store_is_created(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("SHADOW313_EVENT_STORE_PATH", raising=False)

    assert isinstance(DEFAULT_DB_PATH, str)
    assert DEFAULT_DB_PATH.startswith("~")
    store = SQLiteEventStore()

    assert store.path == (tmp_path / ".shadow313" / "platform-events.sqlite3").resolve()


def test_event_bus_api_normalizes_configured_key_whitespace(tmp_path, monkeypatch):
    monkeypatch.setenv("SHADOW313_EVENT_BUS_API_KEY", "  event-api-key  ")
    publisher = SecureEventPublisher(tmp_path / "event-key.sqlite3")
    client = TestClient(publisher.build_app())

    response = client.get(
        "/api/events",
        headers={"x-api-key": "event-api-key"},
    )

    assert response.status_code == 200

def test_event_store_rejects_symlink_database_path(tmp_path):
    import pytest

    if os.name != "posix":
        pytest.skip("symlink permission semantics are platform-specific")
    target = tmp_path / "target.sqlite3"
    target.write_bytes(b"not a database")
    link = tmp_path / "linked.sqlite3"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="must not be a symlink"):
        SQLiteEventStore(link)

def test_event_store_rejects_hard_linked_database(tmp_path):
    import pytest

    database = tmp_path / "events.sqlite3"
    database.write_bytes(b"not a database")
    try:
        os.link(database, tmp_path / "second-link.sqlite3")
    except OSError:
        pytest.skip("hard links are unavailable in this environment")
    with pytest.raises(ValueError, match="multiple hard links"):
        SQLiteEventStore(database)

def test_event_store_rejects_shared_writable_parent(tmp_path):
    import pytest

    shared = tmp_path / "shared"
    shared.mkdir(mode=0o700)
    if os.name == "posix":
        shared.chmod(0o777)
        with pytest.raises(ValueError, match="permissions must be 0700"):
            SQLiteEventStore(shared / "events.sqlite3")
def test_secure_publisher_redacts_sensitive_payload_fields_and_strings(tmp_path):
    publisher = SecureEventPublisher(tmp_path / "redaction.sqlite3")
    publisher.publish(
        PlatformEvent(
            event_type="detection.alert",
            source="unit-test",
            severity="HIGH",
            payload={
                "password": "do-not-store",
                "nested": {"api_key": "secret-key", "note": "Authorization: Bearer abc.def.ghi"},
                "message": "token=raw-token-value",
            },
        )
    )
    stored = publisher.get_events()[0]
    assert stored.payload["password"] == "[REDACTED]"
    assert stored.payload["nested"]["api_key"] == "[REDACTED]"
    assert "abc.def.ghi" not in stored.payload["nested"]["note"]
    assert "raw-token-value" not in stored.payload["message"]

def test_secure_publisher_rejects_non_finite_payload_values(tmp_path):
    import pytest

    publisher = SecureEventPublisher(tmp_path / "invalid-payload.sqlite3")
    with pytest.raises(ValueError, match="finite JSON values"):
        publisher.publish(
            PlatformEvent(
                event_type="test",
                source="unit-test",
                severity="INFO",
                payload={"score": float("nan")},
            )
        )

def test_secure_publisher_returns_redacted_detection_event(tmp_path):
    publisher = SecureEventPublisher(tmp_path / "detection-redaction.sqlite3")
    event = publisher.publish_detection(
        source="unit-test",
        technique_id="T1059",
        score=0.9,
        details={"authorization": "Bearer do-not-return", "summary": "alert"},
    )
    assert event.payload["details"]["authorization"] == "[REDACTED]"
    stored = publisher.get_events()[0]
    assert stored.payload["details"]["authorization"] == "[REDACTED]"
def test_sqlite_store_redacts_payloads_even_when_appended_directly(tmp_path):
    store = SQLiteEventStore(tmp_path / "direct-redaction.sqlite3")
    store.append(PlatformEvent(
        event_type="detection.alert",
        source="unit-test",
        severity="HIGH",
        payload={"password": "do-not-store", "note": "Bearer token-value"},
    ))
    event = store.get_all()[0]
    assert event.payload["password"] == "[REDACTED]"
    assert "token-value" not in event.payload["note"]