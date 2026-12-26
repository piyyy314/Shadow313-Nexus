"""Authenticated FastAPI interface for the local quantum service."""

import hashlib
import os
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from typing import Any


class _RateLimiter:
    """Process-local limiter for development and single-process tests only."""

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


class RedisRateLimiter:
    """Atomic shared sliding-window limiter backed by Redis."""

    _SCRIPT = """
    local key = KEYS[1]
    local now = tonumber(ARGV[1])
    local window = tonumber(ARGV[2])
    local limit = tonumber(ARGV[3])
    local member = ARGV[4]
    redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
    local count = redis.call('ZCARD', key)
    if count >= limit then return 0 end
    redis.call('ZADD', key, now, member)
    redis.call('PEXPIRE', key, window)
    return 1
    """

    def __init__(self, redis_url: str, limit: int, window_seconds: float = 60.0):
        if limit < 1 or window_seconds <= 0:
            raise ValueError("Rate-limit bounds must be positive.")
        if os.environ.get("SHADOW313_ENV", "").lower() == "production" and not redis_url.startswith(
            "rediss://"
        ):
            raise ValueError("Production distributed rate limiting requires TLS Redis.")
        try:
            import redis
        except ImportError as exc:
            raise RuntimeError(
                "Install the Redis client to use distributed quantum rate limiting."
            ) from exc
        self.client = redis.Redis.from_url(redis_url, socket_connect_timeout=3, socket_timeout=3)
        self._script = self.client.register_script(self._SCRIPT)
        self.limit = limit
        self.window_ms = int(window_seconds * 1000)

    def allow(self, identity: str) -> bool:
        digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        now_ms = int(time.time() * 1000)
        member = f"{now_ms}:{secrets.token_hex(8)}"
        result = self._script(
            keys=[f"shadow313:quantum:ratelimit:{digest}"],
            args=[now_ms, self.window_ms, self.limit, member],
        )
        return bool(result)


def create_app(
    service,
    *,
    api_key: str | None = None,
    api_keys: Mapping[str, float | None] | None = None,
    api_key_provider: Callable[[], Mapping[str, float | None]] | None = None,
    job_store=None,
    enqueue=None,
    rate_limit_per_minute: int = 60,
    trusted_signing_public_key: bytes | None = None,
    rate_limiter=None,
):
    """Create an authenticated API app with expiring/revocable key support.

    api_keys maps active raw keys to optional Unix expiry timestamps. Supplying
    api_key_provider lets a Vault-backed runtime reload the active key set on
    each request, enabling overlap/rotation/revocation without process restart.
    """
    configured_keys = dict(api_keys or {})
    if api_key:
        configured_keys.setdefault(api_key, None)
    if not configured_keys and api_key_provider is None:
        raise ValueError("At least one quantum API key or API key provider is required.")
    if any(not key or len(key) < 32 for key in configured_keys):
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

    if rate_limiter is None:
        redis_url = os.environ.get("SHADOW313_RATE_LIMIT_REDIS_URL")
        if redis_url:
            rate_limiter = RedisRateLimiter(redis_url, rate_limit_per_minute)
        elif os.environ.get("SHADOW313_ENV", "").lower() == "production":
            raise ValueError(
                "Production quantum API requires SHADOW313_RATE_LIMIT_REDIS_URL "
                "or an explicitly injected distributed rate_limiter."
            )
        else:
            rate_limiter = _RateLimiter(rate_limit_per_minute)

    app = FastAPI(
        title="Shadow313 Quantum API",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    def require_key(x_api_key: str | None, http_request: Request) -> None:
        client_identity = (
            http_request.client.host if http_request.client is not None else "unknown-client"
        )
        try:
            allowed = rate_limiter.allow(client_identity)
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail="Quantum API rate-limit service unavailable",
            ) from exc
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail="Quantum API rate limit exceeded",
            )
        if not x_api_key:
            raise HTTPException(status_code=401, detail="Invalid API key")

        try:
            active_keys = dict(api_key_provider()) if api_key_provider else configured_keys
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail="Quantum API key service unavailable",
            ) from exc

        now = time.time()
        matched = False
        for candidate, expires_at in active_keys.items():
            if (
                not isinstance(candidate, str)
                or len(candidate) < 32
                or (
                    expires_at is not None
                    and (isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)))
                )
                or (expires_at is not None and expires_at <= now)
            ):
                continue
            matched = secrets.compare_digest(x_api_key, candidate) or matched
        if not matched:
            raise HTTPException(status_code=401, detail="Invalid or expired API key")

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
            kwargs = {"backend": request.backend, "shots": request.shots}
            if request.anchor_to_ipfs:
                kwargs["anchor_to_ipfs"] = True
            runner = getattr(service, "run", None)
            if not callable(runner):
                runner = getattr(service, "execute", None)
            if not callable(runner):
                raise HTTPException(
                    status_code=503,
                    detail="Quantum service operation is unavailable",
                )
            return runner(request.goal, **kwargs)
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
                detail=(
                    "IPFS anchoring is not supported for queued jobs; "
                    "use explicit synchronous opt-in."
                ),
            )
        if job_store is None or enqueue is None:
            raise HTTPException(
                status_code=503,
                detail="Asynchronous quantum queue is not configured",
            )
        job = job_store.create(request.goal, request.backend, request.shots)
        try:
            task = enqueue(job["job_id"], request.goal, request.backend, request.shots)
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
        return {"job_id": job["job_id"], "task_id": task_id, "state": "queued"}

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
            TemporalBinder.verify(record, trusted_public_key=trusted_signing_public_key)
            if trusted_signing_public_key is not None
            else False
        )
        return {
            "signature_valid": signature_valid,
            "trusted_identity_verified": trusted,
        }

    return app
