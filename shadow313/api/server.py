"""FastAPI REST API for Shadow313 NEXUS v4.0.0."""

from __future__ import annotations

import argparse
import logging
import os
from datetime import UTC, datetime
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from shadow313 import __version__
from shadow313.api.access import authorize, insecure_local_dev_enabled, install_limits

HAS_FASTAPI = True
logger = logging.getLogger(__name__)

# ── Models ────────────────────────────────────────────────────────

if HAS_FASTAPI:

    class DetectRequest(BaseModel):
        event: dict[str, Any]
        detectors: list[str] = ["all"]

    class ChatRequest(BaseModel):
        prompt: str = Field(min_length=1, max_length=20000)
        system_prompt: str | None = Field(default=None, max_length=4000)
        context: dict[str, Any] | None = None

    class WebShellScanRequest(BaseModel):
        content: str
        file_path: str | None = None
        mode: str = "content"  # content | access_log

    class BindCreateRequest(BaseModel):
        payload: dict[str, Any]
        metadata: dict[str, Any] | None = None

    class ReconRequest(BaseModel):
        target: str
        mode: str = "passive"
        ports: str | None = None

    class VulnRequest(BaseModel):
        target: str | None = None
        cve_id: str | None = None
        from_session: str | None = None


# ── App factory ───────────────────────────────────────────────────


def create_app(api_key: str | None = None) -> FastAPI:
    if not HAS_FASTAPI:
        raise ImportError("fastapi and uvicorn are required: pip install fastapi uvicorn")

    api_key = api_key or os.environ.get("SHADOW313_API_KEY")
    if api_key is not None:
        api_key = api_key.strip()
    # Fail closed: unset/unknown SHADOW313_ENV is production-like. Only an
    # explicit SHADOW313_ENV=development relaxes key-strength validation,
    # and even then unauthenticated access needs the separate
    # SHADOW313_ALLOW_INSECURE_LOCAL_DEV opt-in (see api/access.py).
    if os.environ.get("SHADOW313_ENV", "production").strip().lower() != "development":
        placeholder_keys = {
            "replace-with-a-random-api-key",
            "change-me",
            "your-api-key",
        }
        if not api_key or api_key.strip().lower() in placeholder_keys or len(api_key) < 32:
            raise RuntimeError(
                "SHADOW313_API_KEY must be a non-placeholder value "
                "of at least 32 characters in production "
                "(SHADOW313_ENV unset defaults to production; set "
                "SHADOW313_ENV=development only for local development)"
            )

    # Interactive docs/OpenAPI are a local-development feature. Require
    # both the development environment and the explicit opt-in so a stray
    # opt-in variable cannot publish the schema from a production process.
    _docs_enabled = (
        os.environ.get("SHADOW313_ENV", "production").strip().lower() == "development"
        and insecure_local_dev_enabled()
    )
    # Never let FastAPI mount its unauthenticated docs/OpenAPI routes.
    # When docs are enabled below, equivalent routes are registered with
    # the same API-key dependency as every other protected route, so a
    # reachable interface (or a same-host reverse proxy/tunnel making a
    # remote caller look like loopback) cannot read the schema without
    # the configured key. Loopback alone is not trusted here.
    app = FastAPI(
        title="Shadow313 NEXUS API",
        description="Local-First AI-Powered Security Intelligence — REST Interface",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    # CORS — allow Open WebUI and local dashboard
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:3000",
            "http://localhost:8080",
            "http://localhost:7313",
            "http://open-webui:8080",
            "https://shadow313.com",
            "https://shadow313.dev",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ── Auth dependency ───────────────────────────────────────────
    def verify_api_key(request: Request) -> str:
        authorize(request, api_key)
        # A shared API key authenticates the service credential, not a human.
        # Case activity must never trust analyst identity from request payloads.
        return "api-key" if api_key else "insecure-local-dev"

    if _docs_enabled:
        from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
        from fastapi.responses import JSONResponse

        @app.get("/api/openapi.json", include_in_schema=False)
        async def openapi_schema(_: str = Depends(verify_api_key)):
            return JSONResponse(app.openapi())

        @app.get("/api/docs", include_in_schema=False)
        async def swagger_docs(_: str = Depends(verify_api_key)):
            return get_swagger_ui_html(
                openapi_url="/api/openapi.json", title=f"{app.title} - Swagger UI"
            )

        @app.get("/api/redoc", include_in_schema=False)
        async def redoc_docs(_: str = Depends(verify_api_key)):
            return get_redoc_html(
                openapi_url="/api/openapi.json", title=f"{app.title} - ReDoc"
            )

    # ShiatoAli SOC vertical slice: durable events + defensive alert generation.
    from shadow313.v4.shiatoali.router import build_router as build_shiatoali_router

    app.include_router(build_shiatoali_router(verify_api_key))

    install_limits(app)

    # ── Routes ────────────────────────────────────────────────────

    @app.get("/api/status")
    async def status():
        return {
            "status": "operational",
            "version": __version__,
            "service": "shadow313-nexus-api",
            "timestamp": datetime.now(UTC).isoformat(),
            "modules": {
                "recon": True,
                "vuln": True,
                "network": True,
                "defense": True,
                "quantum": True,
                "detection": True,
                "webshell": True,
            },
            # These describe the HTTP API surface, not local CLI module availability.
            "api_endpoints": {
                "chat": "requires_configured_ai_backend",
                "recon_scan": "unavailable",
                "vulnerability_scan": "unavailable",
                "detection": "available",
                "webshell_scan": "available",
                "shiatoali_soc": "available",
                "bind_receipts": "disabled_unsigned_api_until_signed_provider",
            },
        }

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/api/modules")
    async def list_modules(_: str = Depends(verify_api_key)):
        return {
            "modules": [
                {"name": "recon", "version": __version__, "status": "active"},
                {"name": "vuln", "version": __version__, "status": "active"},
                {"name": "exploit", "version": __version__, "status": "lab_only"},
                {"name": "network", "version": __version__, "status": "active"},
                {"name": "defense", "version": __version__, "status": "active"},
                {"name": "quantum", "version": __version__, "status": "active"},
                {"name": "plugins", "version": __version__, "status": "active"},
                {"name": "cicd", "version": __version__, "status": "active"},
                {"name": "docs", "version": __version__, "status": "active"},
            ]
        }

    @app.post("/api/chat")
    async def chat(req: ChatRequest, _: str = Depends(verify_api_key)):
        """Run inference off the event loop so slow providers cannot block API traffic."""
        from starlette.concurrency import run_in_threadpool

        def generate_response():
            from shadow313.core.ai_engine import AIEngine
            from shadow313.core.config import Config

            engine = AIEngine(Config().get("ai", default={}))
            if engine.backend == "disabled":
                raise HTTPException(503, detail="AI backend is disabled")
            if not engine.is_available():
                raise HTTPException(
                    503,
                    detail="AI backend is unavailable or its API key is missing",
                )

            answer = engine.chat(
                req.prompt,
                system_prompt=req.system_prompt,
                context=req.context,
            )
            if answer.startswith("[AI error"):
                raise HTTPException(502, detail="AI provider request failed")
            return {
                "status": "ok",
                "backend": engine.backend,
                "model": engine.model,
                "response": answer,
            }

        return await run_in_threadpool(generate_response)

    @app.post("/api/detect")
    async def detect(req: DetectRequest, _: str = Depends(verify_api_key)):
        results = {}

        if "all" in req.detectors or "webshell" in req.detectors:
            try:
                from shadow313.v4.detection.webshell_detector import WebShellDetector

                webshell_detector = WebShellDetector()
                score = webshell_detector.score_event(req.event)
                results["webshell"] = {
                    "score": round(score, 4),
                    "detected": score >= 0.65,
                    "technique": "T1505.003",
                }
            except Exception as exc:
                # Detector failures are reported without leaking filesystem,
                # configuration, or provider details to API clients.
                logger.error("Webshell detector failed (%s)", type(exc).__name__)
                results["webshell"] = {
                    "error": "detector_execution_failed",
                    "error_type": type(exc).__name__,
                }

        if "all" in req.detectors or "lolbin" in req.detectors:
            try:
                from shadow313.v4.detection.lolbin_detector import LOLBinDetector

                lolbin_detector = LOLBinDetector()
                alert = lolbin_detector.analyze_event(req.event)
                results["lolbin"] = {
                    "score": alert.risk_score if alert else 0.0,
                    "detected": alert is not None,
                    "technique": "T1218",
                }
            except Exception as exc:
                logger.error("LOLBin detector failed (%s)", type(exc).__name__)
                results["lolbin"] = {
                    "error": "detector_execution_failed",
                    "error_type": type(exc).__name__,
                }

        if any("error" in value for value in results.values()):
            raise HTTPException(503, detail={"status": "detector_unavailable", "results": results})
        return {
            "event": req.event,
            "results": results,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.post("/api/webshell/scan")
    async def webshell_scan(req: WebShellScanRequest, _: str = Depends(verify_api_key)):
        from shadow313.v4.detection.webshell_detector import WebShellDetector

        det = WebShellDetector()
        if req.mode == "access_log":
            result = det.scan_access_log(req.content, source=req.file_path or "<api>")
        else:
            result = det.scan_content(req.content, file_path=req.file_path)
        return result.to_dict()

    @app.get("/api/attck/coverage")
    async def attck_coverage(_: str = Depends(verify_api_key)):
        # Derived from the canonical COVERAGE_MAP; never hardcode
        # coverage figures here (see attack_coverage.coverage_summary).
        from shadow313.v4.attack.attack_coverage import coverage_summary

        return {
            **coverage_summary(),
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.post("/api/bind/create")
    async def bind_create(req: BindCreateRequest, _: str = Depends(verify_api_key)):
        raise HTTPException(
            status_code=503,
            detail=(
                "Signed 313-BIND is not configured. Unsigned receipt creation is disabled; "
                "configure the trusted ML-DSA-65 signer and durable receipt store."
            ),
        )

    @app.get("/api/bind/{bind_id}")
    async def bind_get(bind_id: str, _: str = Depends(verify_api_key)):
        raise HTTPException(
            status_code=503,
            detail=(
                "Signed 313-BIND receipt retrieval is unavailable until the durable store "
                "is configured."
            ),
        )

    @app.get("/api/bind")
    async def bind_list(_: str = Depends(verify_api_key)):
        raise HTTPException(
            status_code=503,
            detail=(
                "Signed 313-BIND receipt listing is unavailable until the durable store "
                "is configured."
            ),
        )

    # Keep unavailable integrations explicit without fabricating successful work.
    @app.post("/api/scan/recon", dependencies=[Depends(verify_api_key)])
    @app.post("/api/scan/vuln", dependencies=[Depends(verify_api_key)])
    @app.post("/api/mobile/scan", dependencies=[Depends(verify_api_key)])
    async def scan_unavailable():
        return {
            "status": "unavailable",
            "message": "No remote scan worker is connected. Use the local CLI.",
        }

    @app.get("/api/mobile/status", dependencies=[Depends(verify_api_key)])
    @app.get("/api/mobile/alerts", dependencies=[Depends(verify_api_key)])
    @app.get("/api/mobile/findings", dependencies=[Depends(verify_api_key)])
    @app.get("/api/mobile/sessions", dependencies=[Depends(verify_api_key)])
    @app.get("/api/audit", dependencies=[Depends(verify_api_key)])
    @app.get("/api/audit/chain", dependencies=[Depends(verify_api_key)])
    @app.get("/api/stream", dependencies=[Depends(verify_api_key)])
    @app.get("/api/events", dependencies=[Depends(verify_api_key)])
    async def data_unavailable():
        return {
            "status": "unavailable",
            "message": "No persisted audit, event, or mobile backend is connected.",
        }

    return app


# ── Entry point ───────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(description="Shadow313 NEXUS API Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", default=8313, type=int, help="Bind port")
    parser.add_argument("--reload", action="store_true", help="Auto-reload on change")
    parser.add_argument("--api-key", default=None, help="API key (optional)")
    args = parser.parse_args()

    if not HAS_FASTAPI:
        print("ERROR: fastapi and uvicorn required — pip install fastapi uvicorn")
        return 1

    api_key = args.api_key or os.environ.get("SHADOW313_API_KEY")
    # Import through the package facade so the persistent event routes and
    # their authentication dependencies are registered for `python -m` too.
    from shadow313.api import create_app as create_integrated_app

    app = create_integrated_app(api_key=api_key)

    print(f"Shadow313 NEXUS API v{__version__}")
    logger.debug(f"  Listening: http://{args.host}:{args.port}")
    logger.debug(f"  Docs:      http://{args.host}:{args.port}/api/docs")
    logger.debug(
        "  Auth:      %s",
        (
            "API key required"
            if api_key
            else "No API key (fail-closed; " "insecure local dev opt-in only)"
        ),
    )

    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="info",
    )


if __name__ == "__main__":
    main()
