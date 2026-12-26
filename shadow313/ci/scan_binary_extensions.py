"""Compiled Extension (.so/.pyd/.dll) Tag-Block Byte & High-Risk C Symbol Scanner."""
from __future__ import annotations

from pathlib import Path
from typing import Any

TAG_BLOCK_UTF8_PREFIX = b"\xf3\xa0\x80"
BIDI_RLO_UTF8 = b"\xe2\x80\xae"
SUSPICIOUS_SYMBOLS = (b"ptrace", b"memfd_create", b"getaddrinfo")


def scan_binary_bytes(raw: bytes, path: str = "<binary>") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if TAG_BLOCK_UTF8_PREFIX in raw:
        findings.append({"rule_id": "BIN_TAG_BLOCK_BYTES", "severity": "CRITICAL", "path": path})
    if BIDI_RLO_UTF8 in raw:
        findings.append({"rule_id": "BIN_BIDI_BYTES", "severity": "HIGH", "path": path})
    matched_syms = [s.decode() for s in SUSPICIOUS_SYMBOLS if s in raw]
    if len(matched_syms) >= 2:
        findings.append({"rule_id": "BIN_SUSPICIOUS_C_SYMBOLS", "severity": "MEDIUM", "path": path, "symbols": matched_syms})
    return findings


def scan_binary_directory(root: str | Path) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for ext in ("*.so", "*.pyd", "*.dll"):
        for p in sorted(Path(root).rglob(ext)):
            results.extend(scan_binary_bytes(p.read_bytes(), str(p)))
    return results
