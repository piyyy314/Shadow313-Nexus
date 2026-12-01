"""Celery queue isolation and bounded worker configuration tests."""

import pytest

from shadow313.quantum_platform.jobs import JobStore
from shadow313.quantum_platform.queue import create_celery_app
from shadow313.quantum_platform.worker import create_worker_app


def test_queue_requires_distinct_broker_and_result_backend(monkeypatch):
    monkeypatch.setenv("SHADOW313_REDIS_BROKER_URL", "rediss://broker.example/0")
    monkeypatch.delenv("SHADOW313_REDIS_RESULT_BACKEND_URL", raising=False)
    with pytest.raises(RuntimeError, match="both required"):
        create_celery_app()

    monkeypatch.setenv(
        "SHADOW313_REDIS_RESULT_BACKEND_URL", "rediss://broker.example/0"
    )
    with pytest.raises(ValueError, match="must be distinct"):
        create_celery_app()


def test_queue_uses_separate_configured_urls(monkeypatch):
    pytest.importorskip("celery")
    monkeypatch.setenv("SHADOW313_REDIS_BROKER_URL", "rediss://broker.example/0")
    monkeypatch.setenv(
        "SHADOW313_REDIS_RESULT_BACKEND_URL", "rediss://results.example/1"
    )
    app = create_celery_app()
    assert app.conf.broker_url == "rediss://broker.example/0"
    assert app.conf.result_backend == "rediss://results.example/1"
    assert app.conf.task_reject_on_worker_lost is True


def test_worker_registers_soft_and_hard_timeouts(monkeypatch, tmp_path):
    pytest.importorskip("celery")
    monkeypatch.setenv("SHADOW313_REDIS_BROKER_URL", "rediss://broker.example/0")
    monkeypatch.setenv(
        "SHADOW313_REDIS_RESULT_BACKEND_URL", "rediss://results.example/1"
    )
    monkeypatch.setenv("SHADOW313_QUANTUM_SOFT_TIME_LIMIT", "30")
    monkeypatch.setenv("SHADOW313_QUANTUM_HARD_TIME_LIMIT", "60")
    app = create_worker_app(job_store=JobStore(tmp_path / "jobs.sqlite3"))
    task = app.tasks["shadow313.quantum.execute"]
    assert task.soft_time_limit == 30
    assert task.time_limit == 60


def test_worker_rejects_invalid_time_limit_order(monkeypatch, tmp_path):
    pytest.importorskip("celery")
    monkeypatch.setenv("SHADOW313_REDIS_BROKER_URL", "rediss://broker.example/0")
    monkeypatch.setenv(
        "SHADOW313_REDIS_RESULT_BACKEND_URL", "rediss://results.example/1"
    )
    monkeypatch.setenv("SHADOW313_QUANTUM_SOFT_TIME_LIMIT", "60")
    monkeypatch.setenv("SHADOW313_QUANTUM_HARD_TIME_LIMIT", "30")
    with pytest.raises(ValueError, match="soft < hard"):
        create_worker_app(job_store=JobStore(tmp_path / "jobs.sqlite3"))


def test_production_queue_requires_tls_for_both_redis_endpoints(monkeypatch):
    monkeypatch.setenv("SHADOW313_ENV", "production")
    monkeypatch.setenv("SHADOW313_REDIS_BROKER_URL", "redis://broker.example/0")
    monkeypatch.setenv(
        "SHADOW313_REDIS_RESULT_BACKEND_URL", "rediss://results.example/1"
    )
    with pytest.raises(ValueError, match="must use TLS"):
        create_celery_app()
