"""shadow313.modules.cicd.secret_scanner — 13-pattern secret scanner with entropy detection."""

from __future__ import annotations
import math
import os
import re
from pathlib import Path

PATTERNS: list[tuple[str, str, str]] = [
    ("SECRET-AWS-KEY", "AWS Access Key ID", r"AKIA[0-9A-Z]{16}"),
    (
        "SECRET-AWS-SECRET",
        "AWS Secret Access Key",
        r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}",
    ),
    (
        "SECRET-GITHUB-TOKEN",
        "GitHub Personal Access Token",
        r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}",
    ),
    ("SECRET-SLACK-TOKEN", "Slack Token", r"xox[baprs]-[A-Za-z0-9\-]{10,48}"),
    ("SECRET-PRIVATE-KEY", "Private Key Material", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY"),
    (
        "SECRET-GENERIC-KEY",
        "Generic API Key",
        r"(?i)(api[_\-]?key|apikey|secret[_\-]?key)\s*[=:]\s*['\"]?[A-Za-z0-9]{20,}",
    ),
    (
        "SECRET-DB-PASSWORD",
        "Database Password",
        r"(?i)(db_password|database_password|mysql_password|postgres_password)\s*[=:]\s*['\"]?\S{8,}",
    ),
    ("SECRET-GOOGLE-KEY", "Google API Key", r"AIza[0-9A-Za-z\-_]{35}"),
    ("SECRET-STRIPE-KEY", "Stripe Secret Key", r"sk_live_[A-Za-z0-9]{24,}"),
    (
        "SECRET-JWT",
        "JSON Web Token",
        r"eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}",
    ),
    ("SECRET-SENDGRID", "SendGrid API Key", r"SG\.[A-Za-z0-9\-._]{22,}\.[A-Za-z0-9\-._]{43,}"),
    (
        "SECRET-HARDCODED-PW",
        "Hardcoded Password",
        r"(?i)(password|passwd|pwd)\s*=\s*['\"][^'\"]{8,}['\"]",
    ),
    ("SECRET-OTX-KEY", "AlienVault OTX API Key", r"[0-9a-f]{64}"),
]

HIGH_ENTROPY_THRESHOLD = 4.5
HIGH_ENTROPY_MIN_LEN = 20

IGNORE_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".map",
    ".lock",
    ".min.js",
    ".min.css",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
}
IGNORE_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    ".mypy_cache",
}


def _shannon_entropy(s: str) -> float:
    """Return character entropy in bits, or zero for an empty string."""
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((f / len(s)) * math.log2(f / len(s)) for f in freq.values())


class SecretScanner:
    def scan_directory(self, path: str, max_file_size: int = 1_000_000) -> list[dict]:
        """Return secret findings from eligible files recursively below path.

        Skip ignored directories, extensions, and files larger than
        max_file_size bytes. Missing roots, traversal failures, and file-read
        failures raise instead of being reported as a clean scan.
        """
        findings = []
        base = Path(path)
        if not base.exists():
            raise FileNotFoundError(f"Secret scan root does not exist: {base}")
        if base.is_symlink():
            raise OSError(f"Secret scan root must not be a symlink: {base}")
        if not base.is_dir():
            raise NotADirectoryError(f"Secret scan root is not a directory: {base}")

        pending = [base]
        while pending:
            current = pending.pop()
            # os.scandir raises on traversal failures; pathlib.rglob may hide
            # some filesystem errors and make an incomplete scan look clean.
            with os.scandir(current) as entries:
                for entry in sorted(entries, key=lambda item: item.name):
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in self.IGNORE_DIRS:
                            pending.append(Path(entry.path))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue

                    file_path = Path(entry.path)
                    if any(file_path.name.lower().endswith(ext) for ext in IGNORE_EXTENSIONS):
                        continue
                    if entry.stat(follow_symlinks=False).st_size > max_file_size:
                        continue
                    findings.extend(self._scan_file(file_path))
        return findings

    def scan_diff(self, diff_text: str) -> list[dict]:
        """Return pattern and entropy findings from added lines in a unified diff.

        Line numbers refer to the diff text, starting at one. Pattern findings
        are redacted before truncation; entropy-only findings never include the candidate value.
        """
        findings = []
        lines = diff_text.splitlines()
        current_file = ""
        for lineno, line in enumerate(lines, 1):
            if line.startswith("--- ") or line.startswith("+++ "):
                current_file = line[4:].strip().lstrip("b/")
            if line.startswith("+") and not line.startswith("+++"):
                content = line[1:]
                for rule_id, desc, pattern in PATTERNS:
                    if re.search(pattern, content):
                        findings.append(
                            {
                                "rule_id": rule_id,
                                "desc": desc,
                                "file": current_file,
                                "line": lineno,
                                "content": self._redact(content.strip())[:120],
                                "severity": "critical",
                                "source": "git_diff",
                            }
                        )
                # High entropy check
                for token in re.findall(r"[A-Za-z0-9+/=_\-]{20,}", content):
                    if _shannon_entropy(token) >= HIGH_ENTROPY_THRESHOLD:
                        findings.append(
                            {
                                "rule_id": "SECRET-HIGH-ENTROPY",
                                "desc": "High-entropy string detected",
                                "file": current_file,
                                "line": lineno,
                                "content": "[REDACTED: high-entropy value]",
                                "severity": "high",
                                "source": "git_diff",
                            }
                        )
                        break
        return findings

    def _scan_file(self, path: Path) -> list[dict]:
        """Return findings with one-based source line numbers.

        Filesystem read errors propagate so callers cannot mistake an incomplete
        scan for a clean result. Pattern findings are redacted before truncation;
        entropy-only findings never include the candidate value.
        """
        findings = []
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            for rule_id, desc, pattern in PATTERNS:
                if re.search(pattern, line):
                    findings.append(
                        {
                            "rule_id": rule_id,
                            "desc": desc,
                            "file": str(path),
                            "line": lineno,
                            "content": self._redact(line.strip())[:120],
                            "severity": "critical",
                            "source": "file_scan",
                        }
                    )
            for token in re.findall(r"[A-Za-z0-9+/=_\-]{20,}", line):
                if _shannon_entropy(token) >= HIGH_ENTROPY_THRESHOLD:
                    findings.append(
                        {
                            "rule_id": "SECRET-HIGH-ENTROPY",
                            "desc": "High-entropy string detected",
                            "file": str(path),
                            "line": lineno,
                            "content": "[REDACTED: high-entropy value]",
                            "severity": "high",
                            "source": "file_scan",
                        }
                    )
                    break
        return findings

    @staticmethod
    def _redact(text: str) -> str:
        """Redact credential values from report snippets before they leave the scanner."""
        patterns = [
            (r"AKIA[0-9A-Z]{16}", "[REDACTED_AWS_KEY]"),
            (r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}", "[REDACTED_GITHUB_TOKEN]"),
            (r"xox[baprs]-[A-Za-z0-9-]{10,48}", "[REDACTED_SLACK_TOKEN]"),
            (r"AIza[0-9A-Za-z_-]{35}", "[REDACTED_GOOGLE_KEY]"),
            (r"sk_live_[A-Za-z0-9]{24,}", "[REDACTED_STRIPE_KEY]"),
            (r"SG\.[A-Za-z0-9._-]{22,}\.[A-Za-z0-9._-]{43,}", "[REDACTED_SENDGRID_KEY]"),
            (r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}", "[REDACTED_JWT]"),
            (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY_HEADER]"),
            (
                r"(?i)\b(?:aws_secret_access_key|api[_-]?key|apikey|secret[_-]?key|db_password|database_password|mysql_password|postgres_password|password|passwd|pwd)\b\s*([=:])\s*(?:'[^']*'|\"[^\"]*\"|[^\s,;]+)",
                "[REDACTED_CREDENTIAL]=[REDACTED]",
            ),
            (r"(?i)\b[0-9a-f]{64}\b", "[REDACTED_HIGH_ENTROPY_KEY]"),
        ]
        for pattern, replacement in patterns:
            text = re.sub(pattern, replacement, text)
        return text
    # Expose IGNORE_DIRS as class attribute for external use
    IGNORE_DIRS = IGNORE_DIRS
