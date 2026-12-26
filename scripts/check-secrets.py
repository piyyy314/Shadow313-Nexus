#!/usr/bin/env python3
"""Scan every tracked text file for credential-like assignments and known secret formats.

Only exact path + exact line-fingerprint exceptions are permitted for reviewed
synthetic fixtures. Candidate values are never printed in diagnostics.
"""

import hashlib
import json
import re
import subprocess
from pathlib import Path

PATTERNS = [
    r"AKIA[0-9A-Z]{16}",
    r"sk-[a-zA-Z0-9]{32,}",
    r"ghp_[a-zA-Z0-9]{36}",
    r"-----BEGIN RSA PRIVATE KEY-----",
    r"-----BEGIN OPENSSH PRIVATE KEY-----",
    r"""(?i)\b[A-Z0-9_]*(?:API[_-]?KEY|JWT[_-]?SECRET|CLIENT[_-]?SECRET|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY)\b\s*[:=]\s*['"][^'"\r\n]{8,}['"]""",
]


def _is_dynamic_reference(value):
    return bool(
        re.search(
            r"\\$\\{\\{.*?\\}\\}|\\$\\([^)]*\\)|\\$\\{[A-Z_][A-Z0-9_]*(?::-[^}]*)?\\}",
            value,
        )
    )


def violations(path, content, fixtures):
    allowed = fixtures.get(path, [])
    for index, line in enumerate(content.splitlines()):
        for pattern in PATTERNS:
            match = re.search(pattern, line)
            if not match:
                continue
            if "API[_-]?KEY" in pattern and len(match.groups()) >= 2:
                key, value = match.group(1), match.group(2)
                normalized_key = re.sub(r"[_-]", "", key).lower()
                normalized_value = re.sub(r"[_-]", "", value).lower()
                if _is_dynamic_reference(value) or normalized_value == normalized_key:
                    continue
            digest = hashlib.sha256(line.encode()).hexdigest()
            if digest not in allowed:
                yield index + 1
            break


def read_tracked_text(path):
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\0" in raw:
        return None
    return raw.decode("utf-8", errors="replace")


def main():
    root = Path(__file__).resolve().parents[1]
    fixtures = json.loads((root / "scripts/secret-fixtures.json").read_text())
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    paths = result.stdout.decode().split("\0")
    errors = 0

    for path in filter(None, paths):
        candidate = root / path
        if (
            path == "scripts/check-secrets.py"
            or candidate.is_symlink()
            or not candidate.is_file()
        ):
            continue
        content = read_tracked_text(candidate)
        if content is None:
            continue
        for line in violations(path, content, fixtures):
            print(f"FAIL: possible secret at {path}:{line} (value withheld)")
            errors += 1

    print(f"Secret scan: {errors} unapproved match(es).")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
