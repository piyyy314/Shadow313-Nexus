"""Dependency Confusion & shadow313-* Wildcard Namespace Guard."""
from __future__ import annotations

from typing import Any

SHADOW313_INTERNAL_PACKAGES: frozenset[str] = frozenset({
    "shadow313-nexus",
    "shadow313-ci",
    "shadow313-utils",
    "shadow313-modules",
    "shadow313-api",
    "shadow313-server",
    "shadow313-platform",
    "shadow313-sdk",
    "nexus-toolkit",
})
SHADOW313_INTERNAL_PREFIXES: tuple[str, ...] = ("shadow313-",)


def check_internal_prefix_on_pypi(public_packages: list[str], authorized_public: frozenset[str] = frozenset({"shadow313-nexus"})) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for raw in public_packages:
        norm = raw.strip().lower().replace("_", "-")
        if norm in authorized_public:
            continue
        if norm in SHADOW313_INTERNAL_PACKAGES or any(norm.startswith(pref) for pref in SHADOW313_INTERNAL_PREFIXES):
            findings.append({
                "rule_id": "DEP_NAMESPACE_CONFUSION",
                "severity": "CRITICAL",
                "package": norm,
                "message": f"Unauthorized internal-namespace package '{norm}' detected on public index.",
            })
    return findings
