"""Optional Celery configuration for long-running provider jobs."""

from __future__ import annotations

import os


def create_celery_app():
    """Create a JSON-only Celery app from an explicitly configured Redis URL."""
    broker_url = os.environ.get("SHADOW313_REDIS_URL")
    if not broker_url:
        raise RuntimeError(
            "SHADOW313_REDIS_URL is required to enable the quantum job queue."
        )
    if not broker_url.startswith(("redis://", "rediss://")):
        raise ValueError("The quantum job queue requires a Redis or TLS Redis URL.")
    try:
        from celery import Celery
    except ImportError as exc:
        raise RuntimeError("Install the 'quantum-queue' extra to enable Celery.") from exc

    app = Celery(
        "shadow313_quantum",
        broker=broker_url,
        backend=broker_url,
    )
    app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        task_acks_late=True,
        worker_prefetch_multiplier=1,
        task_track_started=True,
        broker_connection_retry_on_startup=True,
    )
    return app
