"""Authenticated FastAPI interface for the local quantum service."""

from __future__ import annotations

import secrets
from typing import Any


def create_app(service, *, api_key: str, job_store=None, enqueue=None):
    """Create an authenticated API app. No telemetry or public execution routes."""
    if not api_key or len(api_key) < 32:
        raise ValueError("Quantum API keys must contain at least 32 characters.")

    try:
        from fastapi import FastAPI, Header, HTTPException
        from pydantic import BaseModel, Field
    except ImportError as exc:
        raise RuntimeError("Install the 'dashboard' extra to expose the quantum API.") from exc

    class ExecuteRequest(BaseModel):
        goal: str = Field(min_length=1, max_length=2000)
        backend: str = Field(default="aer", max_length=64)
        shots: int = Field(default=1024, ge=1, le=100_000)

    app = FastAPI(
        title="Shadow313 Quantum API",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    def require_key(x_api_key: str | None = Header(default=None)) -> None:
        if not x_api_key or not secrets.compare_digest(x_api_key, api_key):
            raise HTTPException(status_code=401, detail="Invalid API key")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "shadow313-quantum-local"}

    @app.post("/execute", dependencies=[])
    def execute(
        request: ExecuteRequest,
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_key(x_api_key)
        try:
            return service.execute(
                request.goal,
                backend=request.backend,
                shots=request.shots,
            )
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/jobs", status_code=202)
    def submit_job(
        request: ExecuteRequest,
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_key(x_api_key)
        if job_store is None or enqueue is None:
            raise HTTPException(
                status_code=503,
                detail="Asynchronous quantum queue is not configured",
            )
        job = job_store.create(request.goal, request.backend, request.shots)
        try:
            task = enqueue(
                job["job_id"],
                request.goal,
                request.backend,
                request.shots,
            )
            task_id = getattr(task, "id", str(task))
            job_store.set_task_id(job["job_id"], task_id)
        except Exception as exc:
            job_store.transition(
                job["job_id"],
                "failed",
                error="Queue submission failed",
            )
            raise HTTPException(status_code=503, detail="Quantum job could not be queued") from exc
        return {
            "job_id": job["job_id"],
            "task_id": task_id,
            "state": "queued",
        }

    @app.get("/jobs/{job_id}")
    def get_job(
        job_id: str,
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_key(x_api_key)
        if job_store is None:
            raise HTTPException(status_code=503, detail="Quantum job store is not configured")
        from .jobs import JobStateError
        try:
            return job_store.get(job_id)
        except JobStateError as exc:
            raise HTTPException(status_code=404, detail="Quantum job not found") from exc

    @app.post("/verify-binding")
    def verify_binding(
        record: dict[str, Any],
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, bool]:
        require_key(x_api_key)
        from .binding import TemporalBinder
        return {"valid": TemporalBinder.verify(record)}

    return app
