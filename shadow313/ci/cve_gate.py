"""Stage 12 — Blocking Supply-Chain Security Gate (Fails Closed on HIGH/CRITICAL)."""
from __future__ import annotations

from typing import Any


def evaluate_gate(findings: list[dict[str, Any]], fail_severities: frozenset[str] = frozenset({"HIGH", "CRITICAL"})) -> dict[str, Any]:
    blocking = [f for f in findings if str(f.get("severity", "")).upper() in fail_severities]
    return {
        "passed": len(blocking) == 0,
        "exit_code": 0 if len(blocking) == 0 else 1,
        "total_findings": len(findings),
        "blocking_count": len(blocking),
        "blocking_findings": blocking,
    }
