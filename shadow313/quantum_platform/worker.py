"""Celery worker factory for asynchronous quantum jobs."""

from __future__ import annotations

from collections.abc import Callable

from .jobs import JobStore
from .queue import create_celery_app
from .service import QuantumService


def create_worker_app(
    *,
    job_store: JobStore | None = None,
    service_factory: Callable[[], QuantumService] = QuantumService,
):
    """Register a bounded execution task on an explicitly configured Celery app."""
    app = create_celery_app()
    store = job_store or JobStore()

    @app.task(name="shadow313.quantum.execute", acks_late=True)
    def execute_quantum_job(job_id: str, goal: str, backend: str, shots: int):
        store.transition(job_id, "running")
        try:
            result = service_factory().execute(goal, backend=backend, shots=shots)
        except Exception as exc:
            store.transition(
                job_id,
                "failed",
                error=f"{type(exc).__name__}: quantum execution failed",
            )
            raise
        store.transition(job_id, "completed", result=result)
        return {"job_id": job_id, "state": "completed", "result": result}

    return app
