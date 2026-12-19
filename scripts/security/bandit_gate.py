"""Fail-closed Bandit JSON gate for commit-bound verification.

All findings remain in the uploaded report. High-severity findings and scanner
errors fail the gate; lower-severity findings are reported, not discarded.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def evaluate_report(report: dict[str, Any]) -> tuple[bool, str]:
    errors = report.get("errors", [])
    if not isinstance(errors, list):
        return False, "Bandit report has an invalid errors field."
    if errors:
        return False, "Bandit scan incomplete: " + "; ".join(str(e) for e in errors)
    results = report.get("results")
    if not isinstance(results, list):
        return False, "Bandit report is missing a valid results list."

    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    high = []
    for index, finding in enumerate(results):
        if not isinstance(finding, dict):
            return False, f"Bandit report finding {index} is not a JSON object."
        severity = finding.get("issue_severity")
        if not isinstance(severity, str) or severity.upper() not in counts:
            return False, f"Bandit report finding {index} has a missing or unknown severity."
        severity = severity.upper()
        counts[severity] += 1
        if severity == "HIGH":
            high.append(finding)

    summary = (
        f"Bandit findings retained: HIGH={counts['HIGH']}, "
        f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}."
    )
    if high:
        locations = ", ".join(
            f"{item.get('filename', '<unknown>')}:{item.get('line_number', '?')} "
            f"{item.get('test_id', '')}"
            for item in high
        )
        return False, f"{summary} High-severity findings fail the gate: {locations}"
    return True, summary + " No high-severity findings."


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: bandit_gate.py REPORT.json", file=sys.stderr)
        return 2
    try:
        report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Unable to read Bandit report: {exc}", file=sys.stderr)
        return 2
    if not isinstance(report, dict):
        print("Bandit report root must be a JSON object.", file=sys.stderr)
        return 2
    passed, message = evaluate_report(report)
    print(message, file=sys.stdout if passed else sys.stderr)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
