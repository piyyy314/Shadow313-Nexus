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

CREDENTIAL_KEY = (
    r"[A-Z0-9_]*(?:API[_-]?KEY|JWT[_-]?SECRET|CLIENT[_-]?SECRET|"
    r"ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY)"
)
SECRET_ASSIGNMENT_RE = re.compile(
    rf"""(?i)(?<![A-Z0-9_])["']?(?P<key>{CREDENTIAL_KEY})["']?\s*[:=]\s*(?P<quote>["'])(?P<value>[^'"\r\n]+)(?P=quote)"""
)
DOTENV_ASSIGNMENT_RE = re.compile(
    rf"""(?i)^\s*(?P<key>{CREDENTIAL_KEY})\s*=\s*(?P<value>[^\s#'"\;]+)\s*(?:#.*)?$"""
)

YAML_ASSIGNMENT_RE = re.compile(
    rf"""(?i)^\s*["']?(?P<key>{CREDENTIAL_KEY})["']?\s*:\s*(?P<value>[^\s#'"]+)\s*(?:#.*)?$"""
)

PATTERNS = [
    r"AKIA[0-9A-Z]{16}",
    r"sk-[a-zA-Z0-9]{32,}",
    r"ghp_[a-zA-Z0-9]{36}",
    r"-----BEGIN RSA " + r"PRIVATE KEY-----",
    r"-----BEGIN OPENSSH " + r"PRIVATE KEY-----",
]

def is_dynamic_reference(value):
    value = value.strip()
    # Accept only a complete provider/environment reference. Prefix matches
    # must not exempt a literal suffix from credential detection.
    return bool(
        re.fullmatch(
            (
                r"(?:\$\{\{\s*secrets\.[A-Za-z_][A-Za-z0-9_]*\s*\}\}"
                r"|\$\{[A-Za-z_][A-Za-z0-9_]*\}"
                r"|\$\(openssl\s+rand(?:\s+-hex)?\s+\d+\)"
                r"|\$\(python\s+-c\s+['\"]import\s+secrets;\s*print\(secrets\.token_urlsafe\(\d+\)\)['\"]\))"
            ),
            value,
        )
    )


def violations(path, content, fixtures):
    allowed = fixtures.get(path, [])
    for index, line in enumerate(content.splitlines()):
        matches = [re.search(pattern, line) for pattern in PATTERNS]
        assignments = list(SECRET_ASSIGNMENT_RE.finditer(line))
        if Path(path).name.startswith(".env"):
            assignments.extend(DOTENV_ASSIGNMENT_RE.finditer(line))
        if Path(path).suffix.lower() in {".yaml", ".yml"}:
            assignments.extend(YAML_ASSIGNMENT_RE.finditer(line))
        literal_assignments = [
            item
            for item in assignments
            if not is_dynamic_reference(item.group("value").strip().strip("\\\"'"))
            and re.sub(r"[^a-z0-9]", "", item.group("key").lower())
            != re.sub(r"[^a-z0-9]", "", item.group("value").lower())
        ]
        matches.extend(literal_assignments)
        for match in matches:
            if match is None:
                continue
            digest = hashlib.sha256(line.encode()).hexdigest()
            if digest not in allowed:
                yield index + 1
            break


def read_tracked_text(path):
    # Decode with replacement but retain all readable bytes. In particular, a
    # NUL byte must not exempt the rest of a tracked file from secret scanning.
    raw = path.read_bytes()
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
        if candidate.is_symlink() or not candidate.is_file():
            continue
        try:
            content = read_tracked_text(candidate)
        except OSError as exc:
            # An unreadable tracked file makes the scan incomplete and must fail closed.
            print(f"ERROR: unable to read tracked file {path}: {type(exc).__name__}")
            errors += 1
            continue
        for line in violations(path, content, fixtures):
            print(f"FAIL: possible secret at {path}:{line} (value withheld)")
            errors += 1

    print(f"Secret scan: {errors} unapproved match(es).")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
