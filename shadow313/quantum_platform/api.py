"""Authenticated FastAPI interface for the local quantum service."""

from __future__ import annotations

import secrets
from typing import Any


def create_app(service, *, api_key: str):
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

    @app.post("/verify-binding")
    def verify_binding(
        record: dict[str, Any],
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, bool]:
        require_key(x_api_key)
        from .binding import TemporalBinder
        return {"valid": TemporalBinder.verify(record)}

    return app
