"""FastAPI REST API for Shadow313 NEXUS v4.0.0."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from shadow313 import __version__
from shadow313.api.access import authorize, insecure_local_dev_enabled, install_limits
from shadow313.quantum_platform.binding import TemporalBinder as _TemporalBinder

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

    # Interactive docs/OpenAPI schema are exposed only under the explicit
    # insecure-local-dev opt-in; otherwise they disclose the full API
    # surface to unauthenticated callers.
    _docs_enabled = insecure_local_dev_enabled()
    app = FastAPI(
        title="Shadow313 NEXUS API",
        description="Local-First AI-Powered Security Intelligence — REST Interface",
        version=__version__,
        docs_url="/api/docs" if _docs_enabled else None,
        redoc_url="/api/redoc" if _docs_enabled else None,
        openapi_url="/api/openapi.json" if _docs_enabled else None,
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

    # 313-BIND uses a real ML-DSA-65 signer and durable SQLite receipt store.
    # The signer is initialized lazily on first signing/verification request;
    # failure to load its OS-keychain-wrapped private key fails the request closed.
    _bind_signer = None

    def _get_bind_signer():
        nonlocal _bind_signer
        if _bind_signer is None:
            from shadow313.quantum_platform.binding import TemporalBinder

            _bind_signer = TemporalBinder()
        return _bind_signer

    def _bind_db():
        db_path = Path(
            os.environ.get(
                "SHADOW313_BIND_DB_PATH",
                "~/.shadow313/bind/receipts.sqlite3",
            )
        ).expanduser()
        db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if db_path.is_symlink():
            raise RuntimeError("313-BIND database path must not be a symlink.")
        if os.name == "posix":
            if db_path.parent.stat().st_mode & 0o077:
                raise RuntimeError("313-BIND database directory must be owner-only (0700).")
            if db_path.exists() and db_path.stat().st_mode & 0o077:
                raise RuntimeError("313-BIND database file permissions must be owner-only (0600).")
        database_previously_existed = db_path.exists()
        connection = sqlite3.connect(db_path, timeout=10, isolation_level=None)
        if os.name == "posix" and not database_previously_existed:
            os.chmod(db_path, 0o600)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS bind_receipts (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                bind_id TEXT NOT NULL UNIQUE,
                chain_hash TEXT NOT NULL,
                receipt_json TEXT NOT NULL
            )
            """)
        return connection

    # ── Auth dependency ───────────────────────────────────────────
    def verify_api_key(request: Request) -> str:
        authorize(request, api_key)
        # A shared API key authenticates the service credential, not a human.
        # Case activity must never trust analyst identity from request payloads.
        return "api-key" if api_key else "insecure-local-dev"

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
                "bind_receipts": "ML-DSA-65 signed; persistent SQLite; signer keychain required",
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
            except Exception as e:
                results["webshell"] = {"error": str(e)}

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
            except Exception as e:
                results["lolbin"] = {"error": str(e)}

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
        connection = None
        try:
            binder = _get_bind_signer()
            connection = _bind_db()
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute(
                "SELECT chain_hash FROM bind_receipts ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            prev_hash = previous[0] if previous else "0" * 128

            # All business-relevant fields, including the prior chain link, are
            # inside the ML-DSA-signed canonical payload.
            signed_payload = {
                "payload": req.payload,
                "metadata": req.metadata or {},
                "prev_chain_hash": prev_hash,
                "app_id": "shadow313-nexus-api",
                "app_version": __version__,
            }
            record = binder.create(signed_payload).to_dict()
            timestamp_ns = int(record["timestamp_ns"])
            chain_hash = (
                "sha3_512:"
                + hashlib.sha3_512(
                    f"{record['payload_hash']}:{prev_hash}:{timestamp_ns}".encode("ascii")
                ).hexdigest()
            )
            receipt = {
                **record,
                "timestamp_iso": datetime.fromtimestamp(
                    timestamp_ns / 1_000_000_000, UTC
                ).isoformat(),
                "chain_hash": chain_hash,
                "prev_chain_hash": prev_hash,
                "app_id": "shadow313-nexus-api",
                "app_version": __version__,
                "signature_status": "SIGNED",
                "ipfs_cid": None,
                "ipfs_anchored": False,
            }
            connection.execute(
                "INSERT INTO bind_receipts (bind_id, chain_hash, receipt_json) VALUES (?, ?, ?)",
                (
                    receipt["bind_id"],
                    chain_hash,
                    json.dumps(receipt, sort_keys=True, separators=(",", ":")),
                ),
            )
            connection.execute("COMMIT")
            return receipt
        except HTTPException:
            if connection is not None:
                connection.execute("ROLLBACK")
            raise
        except Exception as exc:
            if connection is not None:
                try:
                    connection.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            logger.exception("313-BIND signing or durable receipt write failed")
            raise HTTPException(
                status_code=503,
                detail="313-BIND signing/storage unavailable; no unsigned receipt was created.",
            ) from exc
        finally:
            if connection is not None:
                connection.close()

    @app.get("/api/bind/{bind_id}/verify")
    async def bind_verify(bind_id: str, _: str = Depends(verify_api_key)):
        connection = None
        try:
            connection = _bind_db()
            row = connection.execute(
                "SELECT sequence FROM bind_receipts WHERE bind_id = ?",
                (bind_id,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail=f"Receipt {bind_id} not found")
            sequence = row[0]
            rows = connection.execute(
                "SELECT sequence, chain_hash, receipt_json FROM bind_receipts "
                "WHERE sequence <= ? ORDER BY sequence ASC",
                (sequence,),
            ).fetchall()
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("313-BIND receipt store unavailable during verification")
            raise HTTPException(503, "313-BIND receipt store unavailable.") from exc
        finally:
            if connection is not None:
                connection.close()

        try:
            # Receipt verification is public-key-only; it must remain available
            # when the private signing key or OS keychain is unavailable.
            previous_chain_hash = "0" * 128
            previous_sequence = 0
            chain_valid = True
            receipt = None
            signature_valid = False

            # Verify every persisted predecessor, not merely the immediately
            # preceding database hash. A tampered/deleted ancestor invalidates
            # the chain even when the requested receipt is individually valid.
            for row_sequence, stored_chain_hash, receipt_json in rows:
                current_receipt = None
                current_signature_valid = False
                current_row_valid = False
                try:
                    current_receipt = json.loads(receipt_json)
                    if not isinstance(current_receipt, dict):
                        raise ValueError("Receipt JSON must be an object.")
                    current_signature_valid = _TemporalBinder.verify(current_receipt)
                    timestamp_ns = current_receipt.get("timestamp_ns")
                    if isinstance(timestamp_ns, bool) or not isinstance(timestamp_ns, int):
                        raise ValueError("Receipt timestamp is invalid.")
                    signed_payload = current_receipt.get("payload")
                    if not isinstance(signed_payload, dict):
                        raise ValueError("Signed payload is invalid.")
                    expected_chain_hash = (
                        "sha3_512:"
                        + hashlib.sha3_512(
                            (
                                f"{current_receipt['payload_hash']}:"
                                f"{current_receipt['prev_chain_hash']}:"
                                f"{timestamp_ns}"
                            ).encode("ascii")
                        ).hexdigest()
                    )
                    current_row_valid = bool(
                        row_sequence == previous_sequence + 1
                        and current_signature_valid
                        and current_receipt.get("chain_hash") == expected_chain_hash
                        and stored_chain_hash == expected_chain_hash
                        and current_receipt.get("prev_chain_hash") == previous_chain_hash
                        and signed_payload.get("prev_chain_hash") == previous_chain_hash
                        and current_receipt.get("app_id") == signed_payload.get("app_id")
                        and current_receipt.get("app_version")
                        == signed_payload.get("app_version")
                    )
                except (KeyError, TypeError, ValueError, UnicodeDecodeError):
                    current_row_valid = False

                chain_valid = chain_valid and current_row_valid
                previous_chain_hash = stored_chain_hash
                previous_sequence = row_sequence
                if row_sequence == sequence:
                    receipt = current_receipt
                    signature_valid = current_signature_valid

            trusted_key_b64 = os.environ.get("SHADOW313_BIND_TRUSTED_PUBLIC_KEY", "").strip()
            if trusted_key_b64:
                trusted_key = base64.b64decode(trusted_key_b64, validate=True)
                trusted_signer = bool(
                    receipt is not None
                    and _TemporalBinder.verify(
                        receipt,
                        trusted_public_key=trusted_key,
                    )
                )
                trust_status = "TRUSTED" if trusted_signer else "UNTRUSTED"
            else:
                trusted_signer = False
                trust_status = "UNPINNED"
            return {
                "bind_id": bind_id,
                "signature_valid": signature_valid,
                "chain_valid": chain_valid,
                "trusted_signer": trusted_signer,
                "trust_status": trust_status,
                "verified": bool(signature_valid and chain_valid and trusted_signer),
                "signature_algorithm": (
                    receipt.get("signature_algorithm") if isinstance(receipt, dict) else None
                ),
            }
        except Exception as exc:
            logger.exception("313-BIND verification failed")
            raise HTTPException(503, "313-BIND verification unavailable.") from exc

    @app.get("/api/bind/{bind_id}")
    async def bind_get(bind_id: str, _: str = Depends(verify_api_key)):
        connection = None
        try:
            connection = _bind_db()
            row = connection.execute(
                "SELECT receipt_json FROM bind_receipts WHERE bind_id = ?",
                (bind_id,),
            ).fetchone()
        except Exception as exc:
            logger.exception("313-BIND receipt store unavailable")
            raise HTTPException(503, "313-BIND receipt store unavailable.") from exc
        finally:
            if connection is not None:
                connection.close()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Receipt {bind_id} not found")
        return json.loads(row[0])

    @app.get("/api/bind")
    async def bind_list(_: str = Depends(verify_api_key)):
        connection = None
        try:
            connection = _bind_db()
            rows = connection.execute(
                "SELECT receipt_json FROM bind_receipts ORDER BY sequence ASC"
            ).fetchall()
            return {"count": len(rows), "receipts": [json.loads(row[0]) for row in rows]}
        except Exception as exc:
            logger.exception("313-BIND receipt store unavailable")
            raise HTTPException(503, "313-BIND receipt store unavailable.") from exc
        finally:
            if connection is not None:
                connection.close()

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
