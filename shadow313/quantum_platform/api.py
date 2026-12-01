"""Authenticated FastAPI interface for the local quantum service."""

import hashlib
import secrets
import threading
import time
from collections import deque
from typing import Any


class _RateLimiter:
    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        if limit < 1:
            raise ValueError("Rate limit must be positive.")
        self.limit = limit
        self.window_seconds = window_seconds
        self._requests: dict[bytes, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, identity: str) -> bool:
        key_digest = hashlib.sha256(identity.encode("utf-8")).digest()
        now = time.monotonic()
        with self._lock:
            if len(self._requests) > 10_000 and key_digest not in self._requests:
                self._requests.clear()
            timestamps = self._requests.setdefault(key_digest, deque())
            while timestamps and now - timestamps[0] >= self.window_seconds:
                timestamps.popleft()
            if len(timestamps) >= self.limit:
                return False
            timestamps.append(now)
            return True


def create_app(
    service,
    *,
    api_key: str,
    job_store=None,
    enqueue=None,
    rate_limit_per_minute: int = 60,
    trusted_signing_public_key: bytes | None = None,
    rate_limiter=None,
):
    """Create an authenticated API app.

    A shared/distributed rate_limiter can be injected by production deployments.
    The process-local limiter is retained only as a development-safe default.
    """
    if not api_key or len(api_key) < 32:
        raise ValueError("Quantum API keys must contain at least 32 characters.")

    try:
        from fastapi import FastAPI, Header, HTTPException, Request
        from pydantic import BaseModel, Field
    except ImportError as exc:
        raise RuntimeError("Install the 'dashboard' extra to expose the quantum API.") from exc

    class ExecuteRequest(BaseModel):
        goal: str = Field(min_length=1, max_length=2000)
        backend: str = Field(default="aer", max_length=64)
        shots: int = Field(default=1024, ge=1, le=100_000)
        anchor_to_ipfs: bool = False

    limiter = rate_limiter or _RateLimiter(rate_limit_per_minute)

    app = FastAPI(
        title="Shadow313 Quantum API",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    def require_key(x_api_key: str | None, http_request: Request) -> None:
        client_identity = (
            http_request.client.host
            if http_request.client is not None
            else "unknown-client"
        )
        if not limiter.allow(client_identity):
            raise HTTPException(
                status_code=429,
                detail="Quantum API rate limit exceeded",
            )
        if not x_api_key or not secrets.compare_digest(x_api_key, api_key):
            raise HTTPException(status_code=401, detail="Invalid API key")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "shadow313-quantum-local"}

    @app.post("/execute")
    def execute(
        request: ExecuteRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_key(x_api_key, http_request)
        try:
            kwargs = {
                "backend": request.backend,
                "shots": request.shots,
            }
            if request.anchor_to_ipfs:
                kwargs["anchor_to_ipfs"] = True
            return service.execute(request.goal, **kwargs)
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/jobs", status_code=202)
    def submit_job(
        request: ExecuteRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_key(x_api_key, http_request)
        if request.anchor_to_ipfs:
            raise HTTPException(
                status_code=400,
                detail="IPFS anchoring is not supported for queued jobs; use explicit synchronous opt-in.",
            )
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
            raise HTTPException(
                status_code=503,
                detail="Quantum job could not be queued",
            ) from exc
        return {
            "job_id": job["job_id"],
            "task_id": task_id,
            "state": "queued",
        }

    @app.get("/jobs/{job_id}")
    def get_job(
        job_id: str,
        http_request: Request,
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_key(x_api_key, http_request)
        if job_store is None:
            raise HTTPException(
                status_code=503,
                detail="Quantum job store is not configured",
            )
        from .jobs import JobStateError

        try:
            return job_store.get(job_id)
        except JobStateError as exc:
            raise HTTPException(status_code=404, detail="Quantum job not found") from exc

    @app.post("/verify-binding")
    def verify_binding(
        record: dict[str, Any],
        http_request: Request,
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, bool]:
        require_key(x_api_key, http_request)
        from .binding import TemporalBinder

        signature_valid = TemporalBinder.verify(record)
        trusted = (
            TemporalBinder.verify(
                record,
                trusted_public_key=trusted_signing_public_key,
            )
            if trusted_signing_public_key is not None
            else False
        )
        return {
            "signature_valid": signature_valid,
            "trusted_identity_verified": trusted,
        }

    return app
