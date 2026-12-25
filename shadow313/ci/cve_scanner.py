"""Stage 5 — Map Advisory Payloads Against Declared Lockfile Dependencies."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any


def parse_locked_package_names(lock_path: str | Path) -> set[str]:
    names: set[str] = set()
    for line in Path(lock_path).read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        pkg = re.split(r"[<>=!~\[]", s, maxsplit=1)[0].strip().lower().replace("_", "-")
        if pkg:
            names.add(pkg)
    return names


def map_advisories_to_dependencies(advisories: list[dict[str, Any]], installed_names: set[str]) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    norm_installed = {n.lower().replace("_", "-") for n in installed_names}
    for adv in advisories:
        pkg = str(adv.get("package", "")).lower().replace("_", "-")
        if pkg in norm_installed:
            hits.append({
                "rule_id": str(adv.get("id", "CVE-UNKNOWN")),
                "severity": str(adv.get("severity", "HIGH")).upper(),
                "package": pkg,
                "message": str(adv.get("summary", f"Advisory affects {pkg}")),
            })
    return hits
