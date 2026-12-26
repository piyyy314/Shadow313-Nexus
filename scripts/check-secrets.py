#!/usr/bin/env python3
"""Scan tracked files, allowing only reviewed fixture fingerprints at exact paths.

Fingerprints avoid duplicating token-shaped test data in the scanner config.
The fixture file contains reviewed, path-specific fingerprints for known detection fixtures.
Adding a fixture requires reviewing both the exact source line and its specific path.
No candidate values are printed in diagnostics.
"""

import hashlib
import json
import re
import subprocess
from pathlib import Path

PATTERNS = [
    r"client_secret",
    r"AKIA[0-9A-Z]{16}",
    r"sk-[a-zA-Z0-9]{32,}",
    r"ghp_[a-zA-Z0-9]{36}",
    r"-----BEGIN RSA PRIVATE KEY-----",
    r"-----BEGIN OPENSSH PRIVATE KEY-----",
]


def violations(path, content, fixtures):
    allowed = fixtures.get(path, [])
    for index, line in enumerate(content.splitlines()):
        for pattern in PATTERNS:
            if re.search(pattern, line):
                digest = hashlib.sha256(line.encode()).hexdigest()
                if digest not in allowed:
                    yield index + 1
                break


def main():
    root = Path(__file__).resolve().parents[1]
    fixtures = json.loads((root / "scripts/secret-fixtures.json").read_text())
    paths = (
        subprocess.run(
            ["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True
        )
        .stdout.decode()
        .split("\0")
    )
    errors = 0
    for path in filter(None, paths):
        # Generated pytest recovery trees contain deliberately malformed fixtures,
        # binary payloads, and broken symlinks; they are not shipped application files.
        parts = Path(path).parts
        if (
            any(part in {"node_modules", "docs-archive", ".github"} for part in parts)
            or path == "scripts/check-secrets.py"
            or path.startswith("shadow313-pytest-recovery")
        ):
            continue
        candidate = root / path
        if candidate.is_symlink() or not candidate.is_file():
            continue
        content = candidate.read_text(encoding="utf-8", errors="replace")
        for line in violations(path, content, fixtures):
            print(f"FAIL: possible secret at {path}:{line} (value withheld)")
            errors += 1
    print(f"Secret scan: {errors} unapproved match(es).")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
