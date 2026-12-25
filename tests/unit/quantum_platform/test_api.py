"""API authentication and request-bound tests."""

import pytest
from fastapi.testclient import TestClient

from shadow313.quantum_platform.api import create_app


class StubService:
    def execute(self, goal, *, backend="aer", shots=1024):
        return {"goal": goal, "backend": backend, "shots": shots}


def test_api_requires_long_key_and_authenticates_requests():
    with pytest.raises(ValueError, match="at least 32"):
        create_app(StubService(), api_key="short")

    client = TestClient(create_app(StubService(), api_key="a" * 40))
    assert client.get("/health").status_code == 200
    assert client.post("/execute", json={"goal": "bell"}).status_code == 401
    response = client.post(
        "/execute",
        json={"goal": "bell", "shots": 512},
        headers={"X-API-Key": "a" * 40},
    )
    assert response.status_code == 200
    assert response.json()["shots"] == 512



def test_async_api_queues_jobs_and_exposes_durable_state(tmp_path):
    from shadow313.quantum_platform.jobs import JobStore

    queued = []

    class FakeTask:
        id = "queued-task-1"

    def enqueue(job_id, goal, backend, shots):
        queued.append((job_id, goal, backend, shots))
        return FakeTask()

    store = JobStore(tmp_path / "jobs.sqlite3")
    client = TestClient(
        create_app(
            StubService(),
            api_key="b" * 40,
            job_store=store,
            enqueue=enqueue,
        )
    )
    headers = {"X-API-Key": "b" * 40}
    response = client.post(
        "/jobs",
        json={"goal": "prepare Bell pair", "backend": "aer", "shots": 256},
        headers=headers,
    )

    assert response.status_code == 202
    body = response.json()
    assert body["state"] == "queued"
    assert queued[0][0] == body["job_id"]
    job_response = client.get(f"/jobs/{body['job_id']}", headers=headers)
    assert job_response.json()["task_id"] == "queued-task-1"
    assert client.get("/jobs/not-a-job", headers=headers).status_code == 404



def test_api_enforces_per_key_rate_limit():
    client = TestClient(
        create_app(
            StubService(),
            api_key="c" * 40,
            rate_limit_per_minute=1,
        )
    )
    headers = {"X-API-Key": "c" * 40}
    first = client.post("/execute", json={"goal": "first"}, headers=headers)
    assert first.status_code == 200
    second = client.post("/execute", json={"goal": "second"}, headers=headers)
    assert second.status_code == 429



def test_api_rate_limits_invalid_credentials_by_client():
    client = TestClient(
        create_app(
            StubService(),
            api_key="d" * 40,
            rate_limit_per_minute=1,
        )
    )
    headers = {"X-API-Key": "incorrect"}
    first = client.post("/execute", json={"goal": "attempt 1"}, headers=headers)
    assert first.status_code == 401
    second = client.post("/execute", json={"goal": "attempt 2"}, headers=headers)
    assert second.status_code == 429


def test_api_key_expiration_and_overlap_rotation():
    import time

    old_key = "e" * 40
    new_key = "f" * 40
    client = TestClient(
        create_app(
            StubService(),
            api_keys={old_key: time.time() - 1, new_key: None},
        )
    )
    assert client.post(
        "/execute", json={"goal": "expired"}, headers={"X-API-Key": old_key}
    ).status_code == 401
    assert client.post(
        "/execute", json={"goal": "active"}, headers={"X-API-Key": new_key}
    ).status_code == 200


def test_api_key_provider_supports_live_revocation_without_restart():
    active = {"g" * 40: None}
    client = TestClient(
        create_app(
            StubService(),
            api_key_provider=lambda: active,
        )
    )
    headers = {"X-API-Key": "g" * 40}
    before = client.post("/execute", json={"goal": "before"}, headers=headers)
    assert before.status_code == 200
    active.clear()
    after = client.post("/execute", json={"goal": "after"}, headers=headers)
    assert after.status_code == 401


def test_production_api_requires_distributed_rate_limiter(monkeypatch):
    monkeypatch.setenv("SHADOW313_ENV", "production")
    monkeypatch.delenv("SHADOW313_RATE_LIMIT_REDIS_URL", raising=False)
    with pytest.raises(ValueError, match="requires SHADOW313_RATE_LIMIT_REDIS_URL"):
        create_app(StubService(), api_key="h" * 40)


def test_api_fails_closed_when_live_vault_key_provider_is_unavailable():
    def unavailable_provider():
        raise RuntimeError("Vault unavailable")

    client = TestClient(
        create_app(
            StubService(),
            api_key_provider=unavailable_provider,
        )
    )
    response = client.post(
        "/execute",
        json={"goal": "must fail closed"},
        headers={"X-API-Key": "z" * 40},
    )
    assert response.status_code == 503
    assert response.json()["detail"] == "Quantum API key service unavailable"


def test_redis_rate_limiter_registers_atomic_shared_script(monkeypatch):
    import sys
    from types import SimpleNamespace

    from shadow313.quantum_platform.api import RedisRateLimiter

    calls = {}

    class FakeRedisClient:
        def register_script(self, script):
            calls["script"] = script

            def run(*, keys, args):
                calls["keys"] = keys
                calls["args"] = args
                return 1

            return run

    class FakeRedis:
        @staticmethod
        def from_url(url, **kwargs):
            calls["url"] = url
            return FakeRedisClient()

    monkeypatch.setitem(sys.modules, "redis", SimpleNamespace(Redis=FakeRedis))
    limiter = RedisRateLimiter("rediss://redis.example/0", limit=10)
    assert limiter.allow("client-a") is True
    assert "ZREMRANGEBYSCORE" in calls["script"]
    assert "ZADD" in calls["script"]
    assert calls["url"] == "rediss://redis.example/0"
    assert calls["keys"][0].startswith("shadow313:quantum:ratelimit:")


def test_production_redis_rate_limiter_requires_tls(monkeypatch):
    from shadow313.quantum_platform.api import RedisRateLimiter

    monkeypatch.setenv("SHADOW313_ENV", "production")
    with pytest.raises(ValueError, match="requires TLS Redis"):
        RedisRateLimiter("redis://redis.example/0", limit=10)
