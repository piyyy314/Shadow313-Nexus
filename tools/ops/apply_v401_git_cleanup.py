#!/usr/bin/env python3
"""One-command post-extract Git index cleanup & local verification runner for Shadow313 v4.0.1."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    print(f"[1/4] Removing shadowed ai_engine.py & untracking generated artifacts in {ROOT} ...")
    dead_ai = ROOT / "shadow313/core/ai_engine.py"
    if dead_ai.exists():
        dead_ai.unlink()
    subprocess.run(["git", "rm", "-f", "--ignore-unmatch", "shadow313/core/ai_engine.py"], cwd=ROOT, check=False)
    for rel in ("dist/manifest.json", "dist/receipts", "local_bundle", ".goals", "scripts/secret-fixtures.json"):
        subprocess.run(["git", "rm", "-r", "--cached", "--ignore-unmatch", rel], cwd=ROOT, check=False)

    print("[2/4] Byte-compiling all packages ...")
    rc = subprocess.call(
        [sys.executable, "-m", "compileall", "-q", "shadow313", "shadow313_sdk", "shadow313_platform", "nexus_toolkit", "ghost-watch-terminal"],
        cwd=ROOT,
    )
    if rc != 0:
        return rc

    print("[3/4] Running HTML local-link audit ...")
    rc = subprocess.call([sys.executable, "scripts/audit_html_links.py"], cwd=ROOT)
    if rc != 0:
        return rc

    print("[4/4] Running repository completeness audit ...")
    aud_rc = subprocess.call([sys.executable, "scripts/repository_completeness_audit.py"], cwd=ROOT)
    if aud_rc == 2:
        print("ERROR: Completeness audit reported FAIL items.")
        return 2
    print("SUCCESS: Shadow313 NEXUS v4.0.1 workspace verified (0 FAIL).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
