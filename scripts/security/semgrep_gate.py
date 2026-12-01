#!/usr/bin/env python3
"""Fail-closed Semgrep JSON report gate for Shadow313 CI."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def is_high_or_critical(finding: dict[str, Any]) -> bool:
    extra = finding.get("extra") or {}
    severity = str(extra.get("severity", "")).upper()
    metadata = extra.get("metadata") or {}
    security_severity = str(metadata.get("security-severity", "")).upper()

    if severity in {"ERROR", "HIGH", "CRITICAL"}:
        return True
    if security_severity in {"HIGH", "CRITICAL"}:
        return True
    try:
        return float(security_severity) >= 7.0
    except (TypeError, ValueError):
        return False


def evaluate_report(report: Any) -> tuple[int, int]:
    if not isinstance(report, dict):
        raise ValueError("Semgrep report must be a JSON object")
    errors = report.get("errors")
    if errors:
        raise ValueError(f"Semgrep scan reported {len(errors)} error(s)")
    findings = report.get("results")
    if not isinstance(findings, list):
        raise ValueError("Semgrep report has no results list")
    high = [finding for finding in findings if isinstance(finding, dict) and is_high_or_critical(finding)]
    return len(findings), len(high)


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: semgrep_gate.py REPORT.json", file=sys.stderr)
        return 2
    report_path = Path(sys.argv[1])
    if not report_path.is_file():
        print(f"Semgrep report missing: {report_path}", file=sys.stderr)
        return 1
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        total, high = evaluate_report(report)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"Semgrep report unavailable or invalid: {exc}", file=sys.stderr)
        return 1

    print(f"Semgrep findings retained: {total} total; {high} high/critical.")
    if high:
        print("Semgrep high/critical findings block this check.", file=sys.stderr)
        return 1
    print("Semgrep OSS high/critical gate passed; full report retained.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
