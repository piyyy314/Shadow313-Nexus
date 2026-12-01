"""Celery worker factory for bounded asynchronous quantum jobs."""

from __future__ import annotations

import os
from collections.abc import Callable

from .jobs import JobStore
from .queue import create_celery_app
from .service import QuantumService


def create_worker_app(
    *,
    job_store: JobStore | None = None,
    service_factory: Callable[[], QuantumService] = QuantumService,
):
    """Register an execution task with soft and hard worker time limits."""
    app = create_celery_app()
    store = job_store or JobStore()

    soft_limit = int(os.environ.get("SHADOW313_QUANTUM_SOFT_TIME_LIMIT", "240"))
    hard_limit = int(os.environ.get("SHADOW313_QUANTUM_HARD_TIME_LIMIT", "300"))
    if soft_limit < 1 or hard_limit <= soft_limit:
        raise ValueError("Quantum worker limits must satisfy 1 <= soft < hard.")

    try:
        from celery.exceptions import SoftTimeLimitExceeded
    except ImportError as exc:
        raise RuntimeError("Celery worker time-limit support is unavailable.") from exc

    @app.task(
        name="shadow313.quantum.execute",
        acks_late=True,
        soft_time_limit=soft_limit,
        time_limit=hard_limit,
    )
    def execute_quantum_job(job_id: str, goal: str, backend: str, shots: int):
        store.transition(job_id, "running")
        try:
            result = service_factory().execute(goal, backend=backend, shots=shots)
        except SoftTimeLimitExceeded:
            store.transition(
                job_id,
                "failed",
                error=(
                    "SoftTimeLimitExceeded: quantum execution exceeded its time budget"
                ),
            )
            raise
        except Exception as exc:
            # The detailed exception remains available to protected worker logs;
            # the durable job record gets a bounded diagnostic without swallowing it.
            detail = str(exc).replace("\n", " ")[:400]
            store.transition(
                job_id,
                "failed",
                error=f"{type(exc).__name__}: {detail}",
            )
            raise
        store.transition(job_id, "completed", result=result)
        return {"job_id": job_id, "state": "completed", "result": result}

    return app
