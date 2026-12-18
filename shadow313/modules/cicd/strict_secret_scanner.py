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
    SecretScanner as BaseSecretScanner,
    _shannon_entropy,
)
from ..quantum.quantum_data import LANG_EXTENSIONS


class SecretScanner(BaseSecretScanner):
    """Scan source files without converting incomplete I/O into clean results."""

    PATTERNS = PATTERNS
    IGNORE_DIRS = IGNORE_DIRS
    IGNORE_EXTENSIONS = IGNORE_EXTENSIONS

    def scan_directory(
        self, dir_path: str, max_file_size: int = 1_000_000
    ) -> list[dict]:
        """Scan recognized source files; missing roots and traversal failures raise."""
        base = Path(dir_path).expanduser()
        try:
            root_stat = base.stat()
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"Quantum source scan directory does not exist: {base}"
            ) from exc
        except OSError as exc:
            raise RuntimeError(
                f"Quantum source scan cannot stat {base}: {type(exc).__name__}"
            ) from exc

        if not stat.S_ISDIR(root_stat.st_mode):
            raise NotADirectoryError(
                f"Quantum source scan path is not a directory: {base}"
            )

        base = base.resolve(strict=True)
        if self.lang and self.lang.lower() not in {
            language.lower() for language in LANG_EXTENSIONS
        }:
            raise ValueError(f"Unsupported source language filter: {self.lang}")

        extensions = {
            extension.lower()
            for language, suffixes in LANG_EXTENSIONS.items()
            if not self.lang or language.lower() == self.lang.lower()
            for extension in suffixes
        }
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
                        f"Quantum source scan cannot follow symlinked directory: {directory}"
                    )
                retained_directories.append(name)
            directories[:] = retained_directories

            for filename in filenames:
                path = Path(current_root) / filename
                if path.suffix.lower() not in extensions:
                    continue
                try:
                    metadata = path.stat()
                except OSError as exc:
                    raise RuntimeError(
                        f"Quantum source scan cannot stat {path}: {type(exc).__name__}"
                    ) from exc
                if not stat.S_ISREG(metadata.st_mode):
                    continue
                if metadata.st_size > max_file_size:
                    raise RuntimeError(
                        f"Quantum source scan refused oversized file {path} "
                        f"({metadata.st_size} bytes; limit {max_file_size})."
                    )
                language = next(
                    language
                    for language, suffixes in LANG_EXTENSIONS.items()
                    if path.suffix.lower() in {suffix.lower() for suffix in suffixes}
                    and (not self.lang or language.lower() == self.lang.lower())
                )
                findings.extend(self._scan_file(path, language))
        return findings

    def scan_file(self, file_path: str, max_file_size: int = 1_000_000) -> list[dict]:
        """Scan one source file; missing, unreadable, or oversized files raise."""
        path = Path(file_path).expanduser()
        try:
            metadata = path.stat()
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Quantum source file does not exist: {path}") from exc
        except OSError as exc:
            raise RuntimeError(
                f"Quantum source scan cannot stat {path}: {type(exc).__name__}"
            ) from exc
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"Quantum source scan target is not a regular file: {path}")
        if metadata.st_size > max_file_size:
            raise RuntimeError(
                f"Quantum source scan refused oversized file {path} "
                f"({metadata.st_size} bytes; limit {max_file_size})."
            )
        return self._scan_file(path, self._detect_lang(path))

    def _scan_file(self, path: Path, lang: str) -> list[dict]:
        """Return findings; unreadable files raise instead of yielding empty results."""
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            raise RuntimeError(
                f"Quantum source scan could not read {path}: {type(exc).__name__}"
            ) from exc

        findings = []
        patterns = self.PATTERNS.get(lang, {})
        for algorithm, signatures in patterns.items():
            for signature in signatures:
                for line_number, line in enumerate(lines, 1):
                    if signature in line:
                        info = self._classify(algorithm)
                        findings.append(
                            {
                                "file": str(path),
                                "line": line_number,
                                "code": line.strip()[:120],
                                "algorithm": algorithm,
                                "quantum": info["vuln"],
                                "reason": info["reason"],
                                "replace": info["replace"],
                                "language": lang,
                            }
                        )

        generic_patterns = [
            (r"\\bMD5\\b", "MD5"),
            (r"\\bSHA[-_]?1\\b", "SHA-1"),
            (r"\\bRC4\\b", "RC4"),
            (r"\\bDES\\b", "DES"),
            (r"RSA[_-]?\\d{3,4}", "RSA"),
            (r"\\bsecp256k1\\b", "ECDSA"),
            (r"\\bP-256\\b", "ECDSA"),
        ]
        for pattern, algorithm in generic_patterns:
            for line_number, line in enumerate(lines, 1):
                if re.search(pattern, line, re.IGNORECASE):
                    info = self._classify(algorithm)
                    if info["vuln"] != "SAFE":
                        findings.append(
                            {
                                "file": str(path),
                                "line": line_number,
                                "code": line.strip()[:120],
                                "algorithm": algorithm,
                                "quantum": info["vuln"],
                                "reason": info["reason"],
                                "replace": info["replace"],
                                "language": lang,
                            }
                        )

        unique = []
        seen = set()
        for finding in findings:
            key = (finding["file"], finding["line"], finding["algorithm"])
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        return unique

    @staticmethod
    def _classify(algorithm: str) -> dict:
        from .quantum_data import classify_algorithm

        return classify_algorithm(algorithm)
