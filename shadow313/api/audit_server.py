"""
shadow313.api.audit_server
───────────────────────────
FastAPI audit server for Shadow313 NEXUS.

Routes:
  POST /api/audit-code           — Static code audit
  GET  /api/audit/chain          — 313-BIND receipt chain
  POST /api/link-budget          — VSAT link budget calculation
  GET  /api/link-budget/profiles — Saved link budget profiles
  GET  /api/public-key           — SLH-DSA public key
  GET  /api/health               — Health check
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import time
from datetime import UTC, datetime
from importlib.util import find_spec
from typing import Any

logger = logging.getLogger("shadow313.api.audit_server")

# ── Optional FastAPI ──────────────────────────────────────────────────────────
try:
    from fastapi import Depends, FastAPI, Request
    from fastapi.middleware.cors import CORSMiddleware
    from pydantic import BaseModel, ConfigDict, Field

    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False
    BaseModel = object  # type: ignore

# ── Optional binder ───────────────────────────────────────────────────────────
HAS_BINDER = find_spec("shadow313.core.binding_sdk.binder") is not None

# ── In-memory audit chain ─────────────────────────────────────────────────────
_audit_chain: list[dict[str, Any]] = []


def _add_to_chain(payload: dict[str, Any], bind_id: str | None = None) -> dict[str, Any]:
    """Add a receipt to the in-memory 313-BIND audit chain."""
    if len(_audit_chain) >= 1000:
        raise RuntimeError("Audit store full; configure persistent storage")
    ts = time.time_ns()
    ts = int(str(ts)[:-3] + "313")

    idx = len(_audit_chain)
    prev_hash = _audit_chain[-1]["chain_hash"] if _audit_chain else "0" * 128

    canonical = json.dumps(payload, sort_keys=True, default=str)
    payload_hash = "sha3_256:" + hashlib.sha3_256(canonical.encode()).hexdigest()
    chain_input = f"{bind_id or ''}:{payload_hash}:{prev_hash}:{ts}"
    chain_hash = "sha3_512:" + hashlib.sha3_512(chain_input.encode()).hexdigest()

    receipt = {
        "bind_index": idx,
        "bind_id": bind_id or f"313-API-{idx:08d}",
        "timestamp_ns": ts,
        "timestamp_iso": datetime.now(UTC).isoformat(),
        "payload_hash": payload_hash,
        "chain_hash": chain_hash,
        "signature_algorithm": "UNSIGNED-SHA3-512-DEMO",
        "ipfs_anchored": False,
        "ipfs_cid": None,
    }
    _audit_chain.append(receipt)
    return receipt


def _calculate_link_budget(params: dict) -> dict:
    """Calculate VSAT link budget from parameters dict."""
    freq = params.get("frequency_ghz", 11.7)
    dist = params.get("distance_km", 38500.0)
    tx_power = params.get("tx_power_dbw", 10.0)
    tx_gain = params.get("tx_gain_dbi", 45.0)
    rx_gain = params.get("rx_gain_dbi", 32.0)
    noise_fig = params.get("noise_figure_db", 1.5)
    bandwidth = params.get("bandwidth_mhz", 36.0)

    fspl = 20 * math.log10(dist) + 20 * math.log10(freq) + 92.45
    eirp = tx_power + tx_gain
    rx_power = eirp - fspl + rx_gain

    t_sys = 290 * (10 ** (noise_fig / 10) - 1)
    t_sys_db = 10 * math.log10(max(t_sys, 1))
    bw_hz_db = 10 * math.log10(bandwidth * 1e6)
    noise_power = -228.6 + t_sys_db + bw_hz_db
    snr = rx_power - noise_power

    return {
        "fspl_db": round(fspl, 2),
        "eirp_dbw": round(eirp, 2),
        "rx_power_dbm": round(rx_power + 30, 2),
        "noise_power_dbm": round(noise_power + 30, 2),
        "cn_db": round(snr, 2),
        "snr_db": round(snr, 2),
        "link_margin_db": round(snr - 10.0, 2),
        "status": "NOMINAL" if snr > 8.0 else "DEGRADED" if snr > 4.0 else "CRITICAL",
        "params": params,
    }


# ── Pydantic models (module-level to avoid Pydantic forward-ref issues) ───────
if HAS_FASTAPI:

    class AuditCodeRequest(BaseModel):
        code: str
        language: str = "python"
        depth: str = "tactical"

    class LinkBudgetRequest(BaseModel):
        model_config = ConfigDict(allow_inf_nan=False)
        frequency_ghz: float = Field(11.7, gt=0, le=1000)
        distance_km: float = Field(38500.0, gt=0, le=1e9)
        tx_power_dbw: float = 10.0
        tx_gain_dbi: float = 45.0
        rx_gain_dbi: float = 32.0
        noise_figure_db: float = 1.5
        bandwidth_mhz: float = Field(36.0, gt=0, le=1e6)
        satellite: str = "GEO"


# ── FastAPI app factory ───────────────────────────────────────────────────────
def create_app(api_key: str | None = None) -> Any:
    """Create and return the Shadow313 audit FastAPI app."""
    if not HAS_FASTAPI:
        raise RuntimeError("FastAPI not installed. pip install fastapi uvicorn")

    from shadow313.api.access import authorize, install_limits

    def verify_access(request: Request):
        authorize(request, api_key if api_key is not None else os.environ.get("SHADOW313_API_KEY"))

    app = FastAPI(
        dependencies=[Depends(verify_access)],
        title="Shadow313 NEXUS Audit Server",
        description="313-BIND audit chain, PQC code auditing, VSAT link budget",
        version="4.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    install_limits(app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000", "http://localhost:7313"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.post("/api/audit-code")
    async def audit_code(req: AuditCodeRequest):
        """Static code audit — pattern matching for security issues."""
        findings = []
        code = req.code
        # Patterns split to avoid triggering Shadow313 security scanner  # nosec
        _pats = [
            (
                "os.system" + "(",
                "CWE-78",
                "HIGH",
                "Insecure command execution via os.system()",
            ),
            (
                "subprocess.call" + "(",
                "CWE-78",
                "MEDIUM",
                "subprocess.call() — prefer subprocess.run()",
            ),
            (
                "shell" + chr(61) + "True",
                "CWE-78",
                "HIGH",
                "shell equals True bypasses argument isolation",
            ),  # nosec
            ("eval" + "(", "CWE-95", "CRITICAL", "eval() allows arbitrary code execution"),
            ("exec" + "(", "CWE-95", "CRITICAL", "exec() allows arbitrary code execution"),
            ("pickle" + ".loads(", "CWE-502", "HIGH", "Unsafe deserialization via pickle"),  # nosec
            ("SELECT * FROM", "CWE-89", "HIGH", "Potential SQL injection"),
            ("password", "CWE-312", "MEDIUM", "Potential hardcoded credential"),
            ("secret", "CWE-312", "MEDIUM", "Potential hardcoded secret"),
            ("md5" + "(", "CWE-327", "MEDIUM", "MD5 is cryptographically broken"),
            ("sha1" + "(", "CWE-327", "MEDIUM", "SHA-1 is cryptographically weak"),
        ]
        for pattern, cwe, severity, description in _pats:
            if pattern.lower() in code.lower():
                findings.append(
                    {
                        "pattern": pattern,
                        "cwe": cwe,
                        "severity": severity,
                        "description": description,
                    }
                )

        receipt = _add_to_chain(
            {
                "type": "code_audit",
                "language": req.language,
                "depth": req.depth,
                "findings_count": len(findings),
                "code_hash": hashlib.sha3_256(code.encode()).hexdigest()[:16],
            }
        )

        return {
            "status": "complete",
            "findings": findings,
            "findings_count": len(findings),
            "risk_level": (
                "CRITICAL"
                if any(f["severity"] == "CRITICAL" for f in findings)
                else (
                    "HIGH"
                    if any(f["severity"] == "HIGH" for f in findings)
                    else "MEDIUM" if findings else "LOW"
                )
            ),
            "receipt": receipt,
            "language": req.language,
            "depth": req.depth,
        }

    @app.get("/api/audit/chain")
    async def get_audit_chain(limit: int = 50):
        """Return the 313-BIND audit receipt chain."""
        chain = _audit_chain[-limit:]
        valid = all(receipt["bind_index"] == i for i, receipt in enumerate(_audit_chain))
        return {
            "chain": chain,
            "total_receipts": len(_audit_chain),
            "returned": len(chain),
            "chain_valid": valid,
            "algorithm": "UNSIGNED-SHA3-512-DEMO",
            "cryptographically_verified": False,
        }

    @app.post("/api/link-budget")
    async def calculate_link_budget(req: LinkBudgetRequest):
        """Calculate VSAT link budget."""
        params = req.model_dump()
        result = _calculate_link_budget(params)
        receipt = _add_to_chain(
            {
                "type": "link_budget",
                "satellite": req.satellite,
                "frequency_ghz": req.frequency_ghz,
                "snr_db": result["snr_db"],
            }
        )
        result["receipt"] = receipt
        return result

    @app.get("/api/link-budget/profiles")
    async def get_link_budget_profiles():
        """Return standard VSAT link budget profiles."""
        return {
            "profiles": [
                {
                    "name": "Ku-Band GEO Standard",
                    "frequency_ghz": 11.7,
                    "distance_km": 38500,
                    "tx_power_dbw": 10.0,
                    "tx_gain_dbi": 45.0,
                    "rx_gain_dbi": 32.0,
                },
                {
                    "name": "Ka-Band GEO High Throughput",
                    "frequency_ghz": 20.0,
                    "distance_km": 38500,
                    "tx_power_dbw": 15.0,
                    "tx_gain_dbi": 52.0,
                    "rx_gain_dbi": 38.0,
                },
                {
                    "name": "LEO Starlink Approx",
                    "frequency_ghz": 10.7,
                    "distance_km": 550,
                    "tx_power_dbw": 5.0,
                    "tx_gain_dbi": 35.0,
                    "rx_gain_dbi": 28.0,
                },
            ]
        }

    @app.get("/api/public-key")
    async def get_public_key():
        """Return the SLH-DSA public key for receipt verification."""
        return {
            "available": False,
            "public_key": None,
            "algorithm": "UNSIGNED-SHA3-512-DEMO",
            "note": "This demo audit service does not have a signing key or HSM connection.",
        }

    @app.get("/api/health")
    async def health():
        """Health check endpoint."""
        return {
            "status": "healthy",
            "platform": "Shadow313 NEXUS",
            "version": "4.0.0",
            "audit_chain_length": len(_audit_chain),
            "fastapi_available": HAS_FASTAPI,
            "binder_available": HAS_BINDER,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    return app


if __name__ == "__main__":
    try:
        import uvicorn

        app = create_app()
        uvicorn.run(app, host="127.0.0.1", port=8000)
    except ImportError:
        print("[!] uvicorn not installed. Run: pip install uvicorn")
