"""Fail-closed wrapper for source-code secret scanning."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from .secret_scanner import (
    HIGH_ENTROPY_THRESHOLD,
    IGNORE_DIRS,
    IGNORE_EXTENSIONS,
    PATTERNS,
    _shannon_entropy,
)
from .secret_scanner import (
    SecretScanner as BaseSecretScanner,
)


class SecretScanner(BaseSecretScanner):
    """Scan repository files without converting incomplete I/O into clean results."""

    PATTERNS = PATTERNS
    IGNORE_DIRS = IGNORE_DIRS
    IGNORE_EXTENSIONS = IGNORE_EXTENSIONS.difference(
        {".lock", ".svg", ".min.js", ".min.css", ".map"}
    )

    def scan_directory(
        self, path: str, max_file_size: int = 1_000_000
    ) -> list[dict]:
        """Scan eligible files; missing roots and traversal failures raise."""
        base = Path(path).expanduser()
        try:
            root_stat = base.stat()
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"Secret scan directory is unavailable: {base}"
            ) from exc
        except OSError as exc:
            raise RuntimeError(
                f"Secret scan cannot stat {base}: {type(exc).__name__}"
            ) from exc

        if not stat.S_ISDIR(root_stat.st_mode):
            raise NotADirectoryError(
                f"Secret scan path is not a directory: {base}"
            )

        base = base.resolve(strict=True)
        findings = []

        def raise_walk_error(error: OSError) -> None:
            raise error

        for current_root, directories, filenames in os.walk(
            base, topdown=True, onerror=raise_walk_error, followlinks=False
        ):
            retained_directories = []
            for name in directories:
                if name in self.IGNORE_DIRS:
                    continue
                directory = Path(current_root) / name
                if directory.is_symlink():
                    raise RuntimeError(
                        f"Secret scan cannot follow symlinked directory: {directory}"
                    )
                retained_directories.append(name)
            directories[:] = retained_directories

            for filename in filenames:
                file_path = Path(current_root) / filename
                if file_path.is_symlink():
                    raise RuntimeError(
                        f"Secret scan cannot follow symlinked file: {file_path}"
                    )
                if any(
                    file_path.name.lower().endswith(extension)
                    for extension in self.IGNORE_EXTENSIONS
                ):
                    continue
                try:
                    metadata = file_path.stat()
                except OSError as exc:
                    raise RuntimeError(
                        f"Secret scan cannot stat {file_path}: {type(exc).__name__}"
                    ) from exc
                if not stat.S_ISREG(metadata.st_mode):
                    continue
                if metadata.st_size > max_file_size:
                    raise RuntimeError(
                        f"Secret scan refused oversized file {file_path} "
                        f"({metadata.st_size} bytes; limit {max_file_size})."
                    )
                findings.extend(self._scan_file(file_path))
        return findings

    def scan_file(
        self, file_path: str, max_file_size: int = 1_000_000
    ) -> list[dict]:
        """Scan one file; missing, unreadable, or oversized files raise."""
        path = Path(file_path).expanduser()
        if path.is_symlink():
            raise RuntimeError(f"Secret scan cannot follow symlinked file: {path}")
        try:
            metadata = path.stat()
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Secret scan file does not exist: {path}") from exc
        except OSError as exc:
            raise RuntimeError(
                f"Secret scan cannot stat {path}: {type(exc).__name__}"
            ) from exc
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"Secret scan target is not a regular file: {path}")
        if metadata.st_size > max_file_size:
            raise RuntimeError(
                f"Secret scan refused oversized file {path} "
                f"({metadata.st_size} bytes; limit {max_file_size})."
            )
        return self._scan_file(path)

    def _scan_file(self, path: Path) -> list[dict]:
        """Return findings; unreadable files raise instead of yielding empty results."""
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise RuntimeError(
                f"Secret scan could not read {path}: {type(exc).__name__}"
            ) from exc

        findings = []
        for line_number, line in enumerate(lines, 1):
            for rule_id, description, pattern in self.PATTERNS:
                if re.search(pattern, line):
                    findings.append(
                        {
                            "rule_id": rule_id,
                            "desc": description,
                            "file": str(path),
                            "line": line_number,
                            "content": self._redact(line.strip()[:120]),
                            "severity": "critical",
                            "source": "file_scan",
                        }
                    )
            for token in re.findall(r"[A-Za-z0-9+/=_\\-]{20,}", line):
                if _shannon_entropy(token) >= HIGH_ENTROPY_THRESHOLD:
                    findings.append(
                        {
                            "rule_id": "SECRET-HIGH-ENTROPY",
                            "desc": "High-entropy string detected",
                            "file": str(path),
                            "line": line_number,
                            "content": self._redact(token[:40]),
                            "severity": "high",
                            "source": "file_scan",
                        }
                    )
                    break
        return findings
