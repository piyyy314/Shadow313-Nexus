"""Optional Celery configuration with separately configured Redis services."""

from __future__ import annotations

import os


def create_celery_app():
    """Create a JSON-only Celery app using distinct broker and result URLs.

    Use separate Redis deployments/failure domains in production. Separate
    logical databases on one Redis instance do not provide HA isolation.
    """
    broker_url = os.environ.get("SHADOW313_REDIS_BROKER_URL")
    backend_url = os.environ.get("SHADOW313_REDIS_RESULT_BACKEND_URL")
    if not broker_url or not backend_url:
        raise RuntimeError(
            "SHADOW313_REDIS_BROKER_URL and SHADOW313_REDIS_RESULT_BACKEND_URL "
            "are both required to enable the quantum job queue."
        )
    production = os.environ.get("SHADOW313_ENV", "").lower() == "production"
    for label, url in (("broker", broker_url), ("result backend", backend_url)):
        if not url.startswith(("redis://", "rediss://")):
            raise ValueError(f"The quantum {label} requires a Redis or TLS Redis URL.")
        if production and not url.startswith("rediss://"):
            raise ValueError(f"Production quantum {label} must use TLS (rediss://).")
    if broker_url == backend_url:
        raise ValueError("Quantum broker and result backend URLs must be distinct.")

    try:
        from celery import Celery
    except ImportError as exc:
        raise RuntimeError("Install the 'quantum-queue' extra to enable Celery.") from exc

    app = Celery(
        "shadow313_quantum",
        broker=broker_url,
        backend=backend_url,
    )
    app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        task_track_started=True,
        broker_connection_retry_on_startup=True,
        result_expires=86400,
    )
    return app
