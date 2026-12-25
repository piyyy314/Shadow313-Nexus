"""Authentication and bounded request handling for local APIs.

Fail-closed by default: when no API key is configured, protected routes
reject every request. The only exception is an explicit, loudly-logged
local-development opt-in (``SHADOW313_ALLOW_INSECURE_LOCAL_DEV=1``) combined
with a loopback client address. The opt-in never bypasses a configured key,
and loopback alone is never sufficient — a reverse proxy on the same host
would otherwise turn every remote request into a "local" one.
"""

import logging
import os
import secrets
from collections import deque
from threading import Lock
from time import monotonic

from fastapi import HTTPException, Request
from starlette.responses import JSONResponse

logger = logging.getLogger("shadow313.api.access")

DEV_OPT_IN_ENV = "SHADOW313_ALLOW_INSECURE_LOCAL_DEV"
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def insecure_local_dev_enabled() -> bool:
    """True only when the operator explicitly opted in to insecure local dev."""
    return os.environ.get(DEV_OPT_IN_ENV, "").strip().lower() in {"1", "true", "yes"}


def _is_loopback(request: Request) -> bool:
    return bool(request.client) and request.client.host in _LOOPBACK_HOSTS


def authorize(request: Request, expected: str | None) -> None:
    provided = request.headers.get("x-api-key", "")
    bearer = request.headers.get("authorization", "")
    if not provided and bearer.startswith("Bearer "):
        provided = bearer[7:]
    if len(provided) > 256:
        raise HTTPException(400, "API key too long")
    if expected:
        if not secrets.compare_digest(provided.encode(), expected.encode()):
            raise HTTPException(401, "API key required or invalid")
        return
    # No key configured: fail closed. Explicit opt-in + loopback only.
    if insecure_local_dev_enabled() and _is_loopback(request):
        logger.warning(
            "INSECURE LOCAL DEV: unauthenticated loopback request allowed "
            "because %s is set and no API key is configured. "
            "Never enable this on a reachable deployment.",
            DEV_OPT_IN_ENV,
        )
        return
    raise HTTPException(
        503,
        "API key is not configured; access denied. Configure "
        "SHADOW313_API_KEY, or set "
        f"{DEV_OPT_IN_ENV}=1 for loopback-only local development.",
    )


class _RequestLimits:
    """ASGI body replay works with both old and current Starlette versions."""

    def __init__(self, app, max_bytes: int, per_minute: int):
        self.app = app
        self.max_bytes = max_bytes
        self.per_minute = per_minute
        self.lock = Lock()
        self.calls = deque()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        now = monotonic()
        with self.lock:
            while self.calls and self.calls[0] <= now - 60:
                self.calls.popleft()
            limited = len(self.calls) >= self.per_minute
            if not limited:
                self.calls.append(now)
        if limited:
            return await JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)(
                scope, receive, send
            )
        chunks = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_bytes:
                return await JSONResponse({"detail": "Request body too large"}, status_code=413)(
                    scope, receive, send
                )
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        return await self.app(scope, replay, send)


def install_limits(app, max_bytes: int = 1_048_576, per_minute: int = 1000) -> None:
    """Per-process global quota and streaming body cap; not distributed limits."""
    app.add_middleware(_RequestLimits, max_bytes=max_bytes, per_minute=per_minute)
