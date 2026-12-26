"""Supply-Chain Lockfile Drift, Maintainer Rotation & Typosquatting Auditor."""
from __future__ import annotations

from typing import Any


def _edit_distance_le1(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    for i in range(len(longer)):
        if longer[:i] + longer[i + 1 :] == shorter:
            return True
    return False


def audit_package_transitions(
    packages: list[dict[str, Any]],
    popular_Corpus: tuple[str, ...] = ("requests", "cryptography", "fastapi", "pydantic", "pyyaml", "urllib3"),
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for pkg in packages:
        name = str(pkg.get("name", "")).lower().strip()
        prev_maint = set(pkg.get("previous_maintainers") or [])
        curr_maint = set(pkg.get("current_maintainers") or [])
        if prev_maint and curr_maint and not (prev_maint & curr_maint):
            findings.append({
                "rule_id": "NEW_MAINTAINER",
                "severity": "HIGH",
                "package": name,
                "message": f"Complete maintainer turnover detected on '{name}' (xz-utils / event-stream pattern).",
            })
        for target in popular_Corpus:
            if _edit_distance_le1(name, target):
                findings.append({
                    "rule_id": "TYPOSQUATTING_CANDIDATE",
                    "severity": "CRITICAL",
                    "package": name,
                    "target": target,
                    "message": f"Package '{name}' is 1 edit away from '{target}'.",
                })
    return findings
