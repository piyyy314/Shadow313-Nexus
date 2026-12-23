#!/usr/bin/env python3
"""Shadow313 NEXUS — Cloudflare Pages redirect manifest guardian.

Backs up, restores, verifies, and merges the root _redirects manifest.
This tool never edits DNS, deployments, HTML pages, or runtime services.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REDIRECTS = Path("_redirects")
ALLOWLIST = Path("site/public-files.json")
BACKUP = Path(".shadow313-redirect-backup.json")
ALLOWED_STATUSES = {"200", "301", "302", "307", "308"}


def parse_routes(contents: str) -> list[tuple[str, str, str]]:
    routes = []
    for line in contents.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            raise ValueError(f"Invalid _redirects entry: {line}")
        source, destination, status = parts[:3]
        if status not in ALLOWED_STATUSES:
            raise ValueError(f"Unsupported redirect status in entry: {line}")
        routes.append((source, destination, status))
    return routes


def backup() -> None:
    contents = REDIRECTS.read_text(encoding="utf-8")
    routes = parse_routes(contents)
    data = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "route_count": len(routes),
        "contents": contents,
    }
    BACKUP.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Backed up {len(routes)} Cloudflare Pages routes to {BACKUP}")


def restore() -> None:
    if not BACKUP.is_file():
        raise SystemExit(f"No backup found at {BACKUP}; run backup first.")
    data = json.loads(BACKUP.read_text(encoding="utf-8"))
    parse_routes(data["contents"])
    REDIRECTS.write_text(data["contents"], encoding="utf-8")
    print(f"Restored {data['route_count']} routes from {data['timestamp']}")


def verify() -> bool:
    routes = parse_routes(REDIRECTS.read_text(encoding="utf-8"))
    allow = set(json.loads(ALLOWLIST.read_text(encoding="utf-8")))
    errors = []
    for source, destination, status in routes:
        if "://" in destination or "*" in destination or ":" in destination:
            continue
        target = "index.html" if destination == "/" else destination.lstrip("/")
        if not Path(target).is_file():
            errors.append(f"{source} -> missing {target}")
        elif status == "200" and target not in allow:
            errors.append(f"{source} -> {target} is not in the public allowlist")
    print(f"Cloudflare Pages routes: {len(routes)}")
    if BACKUP.is_file():
        data = json.loads(BACKUP.read_text(encoding="utf-8"))
        print(f"Backup contains {data.get('route_count', 0)} routes")
    for error in errors:
        print(f"ERROR: {error}")
    if not errors:
        print("OK: all static redirect targets exist and public 200 targets are allowlisted")
    return not errors


def merge() -> None:
    if not BACKUP.is_file():
        raise SystemExit(f"No backup found at {BACKUP}")
    backup_data = json.loads(BACKUP.read_text(encoding="utf-8"))
    backup_routes = parse_routes(backup_data["contents"])
    current_contents = REDIRECTS.read_text(encoding="utf-8")
    current_routes = parse_routes(current_contents)
    current_sources = {source for source, _, _ in current_routes}
    additions = [
        f"{source} {destination} {status}"
        for source, destination, status in backup_routes
        if source not in current_sources
    ]
    if additions:
        REDIRECTS.write_text(
            current_contents.rstrip() + "\n\n# Restored routes from verified local backup\n"
            + "\n".join(additions) + "\n",
            encoding="utf-8",
        )
    print(f"Merged {len(additions)} missing routes; total now {len(parse_routes(REDIRECTS.read_text(encoding='utf-8')))}")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "verify"
    actions = {"backup": backup, "restore": restore, "verify": verify, "merge": merge}
    if command not in actions:
        raise SystemExit(f"Unknown command: {command}. Use: backup, restore, verify, merge.")
    result = actions[command]()
    if command == "verify" and not result:
        raise SystemExit(1)
