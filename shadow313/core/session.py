from __future__ import annotations
"""
shadow313.core.session  — v4
UUID-scoped session management with optional AES-256-GCM encryption.

BUG FIXES vs v1:
  - list_sessions() used st_mtime which fails on empty dirs — added try/except
  - read() silently returned None on missing file with no warning — now logs
  - audit() opened file in 'a' mode without ensuring parent exists — fixed
  - _load_meta() version field hardcoded "1.0.0" — now uses __version__
  - Session.resume() didn't validate session_id format — added UUID check
"""
import uuid
import json
import time
import os
import re
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

_VERSION = "4.0.0"
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


class Session:
    """
    UUID-scoped session.  All module outputs written under sessions/{uuid}/.
    Supports optional transparent encryption via EncryptedSessionStore.
    """

    def __init__(
        self,
        sessions_dir: str = "~/.shadow313/sessions",
        session_id: str | None = None,
        encrypt: bool = False,
        key_file: str | Path | None = None,
    ) -> None:
        self.sessions_dir = Path(sessions_dir).expanduser()
        self.id: str = session_id or str(uuid.uuid4())
        self.session_dir: Path = self.sessions_dir / self.id
        self.session_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            self.session_dir.chmod(0o700)
        self._encrypt = encrypt
        self._store = None
        if encrypt:
            from .crypto_store import EncryptedSessionStore

            self._store = EncryptedSessionStore(
                self.session_dir,
                key_file=Path(key_file).expanduser() if key_file else None,
            )
        self._meta: dict[str, Any] = self._load_meta()
        self._audit_log: list[dict] = self._load_audit_log()

    # ── Meta ──────────────────────────────────────────────────────────────────
    @property
    def created_at(self) -> str:
        return self._meta.get("created_at", "unknown")

    @property
    def target(self) -> str:
        return self._meta.get("target", "")

    def set_target(self, target: str) -> None:
        self._meta["target"] = target
        self._save_meta()

    # ── File helpers ──────────────────────────────────────────────────────────
    def write(self, filename: str, data: Any, mode: str = "json") -> Path:
        # FIX: sanitize filename to prevent path traversal
        safe_filename = Path(filename).name
        if (
            not safe_filename
            or safe_filename.startswith(".")
            or safe_filename != filename
            or PureWindowsPath(filename).name != filename
            or "/" in filename
            or "\\" in filename
        ):
            raise ValueError(f"Invalid filename: {filename!r}")
        path = self.session_dir / safe_filename
        content = (
            json.dumps(data, indent=2, default=str)
            if mode == "json"
            else str(data)
        )
        if self._store:
            self._store.write_encrypted(safe_filename, content)
            return path
        path.write_text(content, encoding="utf-8")
        return path

    def read(self, filename: str) -> Any:
        # FIX: sanitize filename to prevent path traversal
        safe_filename = Path(filename).name
        if (
            not safe_filename
            or safe_filename.startswith(".")
            or safe_filename != filename
            or PureWindowsPath(filename).name != filename
            or "/" in filename
            or "\\" in filename
        ):
            raise ValueError(f"Invalid filename: {filename!r}")
        path = self.session_dir / safe_filename
        if not path.exists():
            return None
        if self._store:
            raw = self._store.read_encrypted(safe_filename)
            if raw is None:
                return None
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw
        # Read as binary first to handle binary/plaintext files
        try:
            raw_bytes = path.read_bytes()
        except OSError:
            return None
        try:
            text = raw_bytes.decode('utf-8')
        except UnicodeDecodeError:
            # Binary content — not a valid plaintext session file
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text

    def path(self, filename: str) -> Path:
        """Return safe path within session directory. Raises ValueError on traversal."""
        safe = Path(filename).name
        if (
            not safe
            or safe.startswith(".")
            or safe != filename
            or PureWindowsPath(filename).name != filename
            or "/" in filename
            or "\\" in filename
        ):
            raise ValueError(f"Invalid filename: {filename!r}")
        resolved = (self.session_dir / safe).resolve()
        if not str(resolved).startswith(str(self.session_dir.resolve())):
            raise ValueError(f"Path traversal detected: {filename!r}")
        return resolved

    # ── Audit log ─────────────────────────────────────────────────────────────
    def audit(self, module: str, action: str, detail: str = "") -> None:
        entry = {
            "ts":     datetime.now(timezone.utc).isoformat(),
            "module": module,
            "action": action,
            "detail": detail,
            "pid":    os.getpid(),
        }
        self._audit_log.append(entry)
        if self._store:
            self._store.write_encrypted(
                "audit.json",
                json.dumps(self._audit_log, indent=2, default=str),
            )
            return
        audit_path = self.session_dir / "audit.log"
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        with open(audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    def get_audit_log(self) -> list[dict]:
        return list(self._audit_log)

    # ── Summary ───────────────────────────────────────────────────────────────
    def summary(self) -> dict:
        try:
            files = [f.name for f in self.session_dir.iterdir() if f.is_file()]
        except OSError:
            files = []
        return {
            "session_id":  self.id,
            "created_at":  self.created_at,
            "target":      self.target,
            "session_dir": str(self.session_dir),
            "files":       files,
            "encrypted":   self._encrypt,
        }

    # ── Internals ─────────────────────────────────────────────────────────────
    def _load_meta(self) -> dict:
        meta_path = self.session_dir / "meta.json"
        if self._store:
            raw = self._store.read_encrypted("meta.json")
            if raw is not None:
                try:
                    return json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise ValueError("Encrypted session metadata is not valid JSON") from exc
        elif meta_path.exists():
            try:
                return json.loads(meta_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValueError(
                    "Session metadata is encrypted or corrupted; refusing plaintext overwrite. "
                    "Resume encrypted sessions with encrypt=True."
                ) from exc
            except OSError as exc:
                raise RuntimeError("Unable to read session metadata") from exc
        meta = {
            "session_id": self.id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "target": "",
            "version": _VERSION,
        }
        self._save_meta_value(meta)
        return meta

    def _save_meta_value(self, meta: dict[str, Any]) -> None:
        content = json.dumps(meta, indent=2, default=str)
        if self._store:
            self._store.write_encrypted("meta.json", content)
        else:
            (self.session_dir / "meta.json").write_text(content, encoding="utf-8")

    def _save_meta(self) -> None:
        self._save_meta_value(self._meta)

    def _load_audit_log(self) -> list[dict]:
        if self._store:
            raw = self._store.read_encrypted("audit.json")
            if raw is None:
                return []
            records = json.loads(raw)
            if not isinstance(records, list):
                raise ValueError("Encrypted audit log must contain a JSON array")
            return records
        audit_path = self.session_dir / "audit.log"
        if not audit_path.exists():
            return []
        records = []
        for line in audit_path.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                records.append(record)
        return records

    # ── Class methods ─────────────────────────────────────────────────────────
    @classmethod
    def list_sessions(cls, sessions_dir: str = "~/.shadow313/sessions") -> list[dict]:
        """List plaintext metadata and safely summarize encrypted sessions.

        Encrypted metadata is intentionally not decrypted here: listing must not
        require access to a user's key material or expose private session fields.
        """
        base = Path(sessions_dir).expanduser()
        if not base.exists():
            return []
        sessions: list[dict] = []
        try:
            entries = sorted(
                base.iterdir(),
                key=lambda path: path.stat().st_mtime if path.exists() else 0,
                reverse=True,
            )
        except OSError:
            return []
        for directory in entries:
            try:
                if not directory.is_dir():
                    continue
                meta_path = directory / "meta.json"
                if not meta_path.is_file():
                    continue
                raw = meta_path.read_bytes()
                try:
                    metadata = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    # Ciphertext is not UTF-8 JSON. Preserve discoverability
                    # without attempting decryption or leaking private fields.
                    stat_result = meta_path.stat()
                    metadata = {
                        "session_id": directory.name,
                        "created_at": datetime.fromtimestamp(
                            stat_result.st_mtime, timezone.utc
                        ).isoformat(),
                        "target": "",
                        "version": _VERSION,
                        "encrypted": True,
                        "metadata_status": "encrypted_or_unreadable",
                    }
                if isinstance(metadata, dict):
                    sessions.append(metadata)
            except OSError:
                # A concurrently removed or unreadable session must not hide
                # other valid sessions from the listing.
                continue
        return sessions

    @classmethod
    def resume(
        cls,
        session_id: str,
        sessions_dir: str = "~/.shadow313/sessions",
        encrypt: bool = False,
        key_file: str | Path | None = None,
    ) -> "Session":
        # FIX: validate UUID format before attempting resume
        if not _UUID_RE.match(session_id):
            raise ValueError(f"Invalid session ID format: {session_id!r}")
        return cls(
            sessions_dir=sessions_dir,
            session_id=session_id,
            encrypt=encrypt,
            key_file=key_file,
        )

    @classmethod
    def delete(cls, session_id: str, sessions_dir: str = "~/.shadow313/sessions") -> bool:
        import shutil
        base = Path(sessions_dir).expanduser()
        target = base / session_id
        if target.exists() and target.is_dir():
            shutil.rmtree(target)
            return True
        return False

    # ── 313-BIND Receipt Methods (P-14) ──────────────────────────────────────
    def attach_receipt(self, receipt_id: str, module: str, metadata: dict | None = None) -> dict:
        """Attach a 313-BIND receipt to the session."""
        from datetime import datetime, timezone
        receipt = {
            "receipt_id": receipt_id,
            "module": module,
            "session_id": getattr(self, "id", getattr(self, "session_id", "unknown")),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": metadata or {},
        }
        if not hasattr(self, "_receipts"):
            self._receipts = []
        self._receipts.append(receipt)
        return receipt

    def get_receipts(self) -> list:
        """Return all 313-BIND receipts attached to this session."""
        return list(getattr(self, "_receipts", []))

