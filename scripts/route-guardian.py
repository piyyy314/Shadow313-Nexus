#!/usr/bin/env python3
"""Read-only validator for the Cloudflare Pages route manifest and _redirects."""

from __future__ import annotations
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROUTES = ROOT / "site" / "routes.json"
PUBLIC = ROOT / "site" / "public-files.json"
RESTRICTED = ROOT / "site" / "restricted-files.json"
REDIRECTS = ROOT / "_redirects"
FUNCTION = ROOT / "functions" / "api" / "[[path]].js"


def verify() -> bool:
    errors: list[str] = []
    routes = json.loads(ROUTES.read_text(encoding="utf-8"))
    public_paths = json.loads(PUBLIC.read_text(encoding="utf-8"))
    restricted_paths = json.loads(RESTRICTED.read_text(encoding="utf-8"))
    public = set(public_paths)
    restricted = set(restricted_paths)

    if routes.get("provider") != "cloudflare-pages":
        errors.append("site/routes.json must declare provider=cloudflare-pages")
    overlap = public & restricted
    if overlap:
        errors.append(f"Restricted files are public: {sorted(overlap)}")
    if len(public) != len(public_paths):
        errors.append("site/public-files.json contains duplicate entries")

    sources: set[str] = set()
    expected_redirects: dict[str, tuple[str, str]] = {}
    for rule in routes.get("rewrites", []):
        source = rule.get("source", "")
        destination = rule.get("destination", "")
        if not source.startswith("/") or not destination.startswith("/"):
            errors.append(f"Invalid route entry: {rule!r}")
            continue
        if source in sources:
            errors.append(f"Duplicate route source: {source}")
        sources.add(source)
        relative = destination.lstrip("/")
        status = str(rule.get("status", 200))
        if status not in ("200", "301", "302"):
            errors.append(f"Unsupported route status {status}: {source}")
            continue
        expected_redirects[source] = (destination, status)
        target = ROOT / relative
        if not target.is_file():
            errors.append(f"Missing route destination: {source} -> {destination}")
        if relative not in public:
            errors.append(f"Route destination is not public-allowlisted: {source} -> {destination}")

    actual_redirects: dict[str, tuple[str, str]] = {}
    for line in REDIRECTS.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) != 3:
            errors.append(f"Malformed _redirects entry: {stripped}")
            continue
        source, destination, status = parts
        actual_redirects[source] = (destination, status)
        if status == "200":
            relative = destination.lstrip("/")
            if relative not in public or not (ROOT / relative).is_file():
                errors.append(f"Invalid static redirect target: {source} -> {destination}")
        elif status in ("301", "302"):
            if destination == "/" and "index.html" not in public:
                errors.append(f"Canonical redirect has no public homepage: {source}")
        else:
            errors.append(f"Unsupported _redirects status {status}: {stripped}")

    for source, expected in expected_redirects.items():
        if actual_redirects.get(source) != expected:
            errors.append(f"_redirects is out of sync with site/routes.json: {source}")

    if not FUNCTION.is_file():
        errors.append("Cloudflare Pages API function is missing: functions/api/[[path]].js")
    if (ROOT / "vercel.json").exists() or (ROOT / "api" / "index.js").exists():
        errors.append("Retired deployment artifacts are still present")

    print(f"Cloudflare static routes: {len(sources)}")
    print(f"Public allowlist entries: {len(public)}")
    print(f"Cloudflare redirect rules: {len(actual_redirects)}")
    print(f"Findings: {len(errors)}")
    for error in errors:
        print(f"ERROR: {error}")
    return not errors


if __name__ == "__main__":
    sys.exit(0 if verify() else 1)
