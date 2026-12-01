"""Celery queue isolation and bounded worker configuration tests."""

import pytest

from shadow313.quantum_platform.queue import create_celery_app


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
