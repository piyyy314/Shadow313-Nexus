"""Plugin IPC Unicode Boundary Validator & Subprocess Sandbox (Closes CRIT-1..CRIT-4)."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import subprocess
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_BIDI_CODEPOINTS = {
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C,
}
_SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "TEMP", "TMP")
_SECRET_PATTERN = re.compile(r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|-----BEGIN [A-Z ]+PRIVATE KEY-----)")


class IPCViolation(ValueError):
    """Raised when plugin IPC data, entrypoint, or dependency violates sandbox policy."""

    def __init__(self, code: str, detail: str, hook: str = "") -> None:
        super().__init__(f"[{code}] {detail}")
        self.code = code
        self.detail = detail
        self.hook = hook

    def to_audit_dict(self) -> dict[str, str]:
        return {"violation_code": self.code, "detail": self.detail, "hook": self.hook}


class UnicodeIPCValidator:
    """4-step IPC boundary validator: null-byte rejection, Tag Block decode, BIDI check, NFKC."""

    def validate_text(self, text: str, hook: str = "") -> str:
        if "\x00" in text:
            raise IPCViolation("IPC_NULL_BYTE", "Null byte detected in plugin IPC stream", hook)

        tag_chars = [chr(ord(ch) - 0xE0000) for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
        if tag_chars:
            decoded = "".join(tag_chars)
            if _SECRET_PATTERN.search(decoded):
                raise IPCViolation("IPC_TAG_BLOCK_EXFIL", "Secret encoded in Unicode Tag Block", hook)
            raise IPCViolation("IPC_TAG_BLOCK", "Unicode Tag Block characters prohibited in IPC", hook)

        for ch in text:
            cp = ord(ch)
            if cp in _BIDI_CODEPOINTS or 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
                raise IPCViolation("IPC_INVISIBLE_OR_BIDI", f"Disallowed codepoint U+{cp:04X}", hook)

        normalized = unicodedata.normalize("NFKC", text)
        if _SECRET_PATTERN.search(normalized):
            raise IPCViolation("IPC_SECRET_LEAK", "Credential pattern detected in plugin IPC output", hook)
        return normalized


@dataclass
class PluginSandbox:
    """Hardened subprocess sandbox closing CRIT-1, CRIT-2, CRIT-3, and CRIT-4."""

    plugin_root: Path
    allowed_packages: frozenset[str] = frozenset({"pyyaml", "rich", "requests", "defusedxml"})
    timeout_s: float = 15.0

    def build_clean_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        """CRIT-1 fix: Strip host secrets; inherit only minimal safe OS runtime variables."""
        env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if extra:
            for k, v in extra.items():
                if any(tok in k.upper() for tok in ("SECRET", "TOKEN", "KEY", "PASSWORD")):
                    raise IPCViolation("SANDBOX_ENV_SECRET", f"Refusing to inject secret env var {k}")
                env[k] = v
        return env

    def resolve_entrypoint(self, entry: str) -> Path:
        """CRIT-2 fix: Canonicalize plugin entrypoint and reject symlink/path traversal."""
        root_real = self.plugin_root.resolve()
        candidate = (self.plugin_root / entry).resolve()
        if root_real not in candidate.parents and candidate != root_real:
            raise IPCViolation("PLUGIN_ENTRY_TRAVERSAL", f"Entrypoint escapes plugin root: {entry}")
        if not candidate.is_file():
            raise IPCViolation("PLUGIN_ENTRY_MISSING", f"Entrypoint file missing: {entry}")
        return candidate

    def verify_declared_dependencies(self, packages: list[str]) -> list[str]:
        """CRIT-3 fix: Block arbitrary pip install from untrusted plugin.yaml manifests."""
        approved: list[str] = []
        for spec in packages:
            pkg_name = re.split(r"[<>=!~\[]", spec.strip(), maxsplit=1)[0].strip().lower()
            if not re.fullmatch(r"[a-z0-9._-]+", pkg_name) or pkg_name not in self.allowed_packages:
                raise IPCViolation("PLUGIN_UNTRUSTED_DEP", f"Package '{spec}' not in sandbox allowlist")
            approved.append(pkg_name)
        return approved

    @staticmethod
    def verify_script_digest(script_text: str, expected_sha256: str) -> None:
        """CRIT-4 fix: Require deterministic SHA-256 integrity match before running remediation scripts."""
        actual = hashlib.sha256(script_text.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(actual, expected_sha256.lower().strip()):
            raise IPCViolation("SCRIPT_INTEGRITY_MISMATCH", "Generated script SHA-256 does not match approved digest")

    def execute_python_entry(self, entry: str, payload_json: str, python_exe: str) -> dict[str, Any]:
        validator = UnicodeIPCValidator()
        validator.validate_text(payload_json, hook="plugin.stdin")
        target = self.resolve_entrypoint(entry)
        proc = subprocess.run(
            [python_exe, "-I", str(target)],
            input=payload_json,
            capture_output=True,
            text=True,
            env=self.build_clean_env(),
            cwd=str(self.plugin_root.resolve()),
            timeout=self.timeout_s,
            check=False,
        )
        clean_out = validator.validate_text(proc.stdout, hook="plugin.stdout")
        return {"returncode": proc.returncode, "stdout": clean_out, "stderr": proc.stderr[:2000]}
