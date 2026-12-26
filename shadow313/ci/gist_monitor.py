"""Layer 10 — Pre-CVE Stealthy PoC & PyPI New-Package Heuristic Monitor."""
from __future__ import annotations

import unicodedata
from datetime import datetime, timezone
from typing import Any

ACCEPTED_RESIDUAL_RISKS: tuple[str, ...] = (
    "SECRET_GIST",
    "PRIVATE_CHANNEL_DISCLOSURE",
    "ZERO_DAY_NO_DISCLOSURE",
)

PROTECTED_BASELINES: tuple[str, ...] = (
    "requests", "cryptography", "pyyaml", "fastapi", "uvicorn", "pydantic", "rich", "shadow313-nexus",
)


def _has_tag_block(text: str) -> bool:
    return any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)


def analyze_pypi_release_metadata(
    meta: dict[str, Any],
    now_utc: datetime | None = None,
    min_age_days: int = 90,
) -> list[dict[str, Any]]:
    """Evaluate PyPI package metadata for Lazarus aging (<90d), NFKC homoglyphs, & Tag Blocks."""
    now = now_utc or datetime.now(timezone.utc)
    findings: list[dict[str, Any]] = []
    name = str(meta.get("name", "")).strip()
    desc = str(meta.get("summary") or meta.get("description") or "")
    author_email = str(meta.get("author_email") or "").strip()
    urls = meta.get("project_urls") or {}

    if not urls and not author_email and not desc.strip():
        findings.append({
            "rule_id": "PYPI_SUSPICIOUS_METADATA",
            "severity": "MEDIUM",
            "package": name,
            "message": f"Package '{name}' lacks VCS URL, author email, and description.",
        })

    first_release_iso = meta.get("first_release_iso")
    if first_release_iso:
        published = datetime.fromisoformat(str(first_release_iso).replace("Z", "+00:00"))
        age_days = (now - published).total_seconds() / 86400.0
        if age_days < min_age_days:
            findings.append({
                "rule_id": "PACKAGE_TOO_NEW",
                "severity": "HIGH",
                "package": name,
                "age_days": round(age_days, 1),
                "message": f"Package '{name}' is {age_days:.1f} days old (< {min_age_days}-day maturity gate).",
            })

    nfkc_name = unicodedata.normalize("NFKC", name).lower()
    if nfkc_name != name.lower() or (
        nfkc_name.replace("_", "-") in PROTECTED_BASELINES and name.lower().replace("_", "-") != nfkc_name.replace("_", "-")
    ):
        findings.append({
            "rule_id": "PYPI_NFKC_HOMOGLYPH",
            "severity": "CRITICAL",
            "package": name,
            "normalized": nfkc_name,
            "message": f"Package '{name}' normalizes under NFKC to '{nfkc_name}'.",
        })

    if _has_tag_block(desc):
        findings.append({
            "rule_id": "PYPI_TAG_BLOCK_IN_DESC",
            "severity": "CRITICAL",
            "package": name,
            "message": f"Package '{name}' embeds invisible Unicode Tag Block characters in description.",
        })

    return findings
