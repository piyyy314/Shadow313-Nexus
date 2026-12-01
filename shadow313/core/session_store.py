"""Local JSON session persistence.

This store does not encrypt data at rest. Use EncryptedSessionStore from
shadow313.core.crypto_store when encrypted persistence is required.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class SessionStore:
    """Plain local JSON session storage with explicit load-error reporting."""

    def __init__(self, store_dir: str | Path = "~/.shadow313/sessions") -> None:
        self.store_dir = Path(store_dir).expanduser()
        self.store_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._set_private_mode(self.store_dir, 0o700)
        self._sessions: dict[str, dict[str, Any]] = {}
        self.load_errors: list[dict[str, str]] = []
        self._load_all()

    @staticmethod
    def _set_private_mode(path: Path, mode: int) -> None:
        """Apply owner-only POSIX permissions where the platform supports them."""
        if os.name == "posix":
            try:
                path.chmod(mode)
            except OSError as exc:
                logger.warning(
                    "Could not set private permissions on %s (%s)",
                    path,
                    type(exc).__name__,
                )

    def create(self, operator: str = "unknown", tags: list[str] | None = None) -> str:
        sid = str(uuid.uuid4())
        ts = time.time_ns()
        ts_313 = int(f"{str(ts)[:-3]}313")
        session = {
            "id": sid,
            "operator": operator,
            "created": datetime.now(UTC).isoformat(),
            "timestamp_ns": ts_313,
            "tags": list(tags or []),
            "artifacts": [],
            "events": [],
            "status": "active",
            "hash": hashlib.sha3_256(f"{sid}{ts_313}".encode()).hexdigest(),
        }
        self._sessions[sid] = session
        self._save(sid)
        return sid

    def get(self, sid: str) -> dict[str, Any] | None:
        return self._sessions.get(sid)

    def add_artifact(self, sid: str, artifact: dict[str, Any]) -> bool:
        if sid not in self._sessions:
            return False
        record = dict(artifact)
        record["timestamp"] = datetime.now(UTC).isoformat()
        self._sessions[sid]["artifacts"].append(record)
        self._save(sid)
        return True

    def add_event(self, sid: str, event_type: str, data: dict[str, Any]) -> bool:
        if sid not in self._sessions:
            return False
        self._sessions[sid]["events"].append(
            {
                "type": event_type,
                "data": data,
                "timestamp": datetime.now(UTC).isoformat(),
                "timestamp_ns": time.time_ns(),
            }
        )
        self._save(sid)
        return True

    def close(self, sid: str) -> bool:
        if sid not in self._sessions:
            return False
        self._sessions[sid]["status"] = "closed"
        self._sessions[sid]["closed"] = datetime.now(UTC).isoformat()
        self._save(sid)
        return True

    def list_sessions(self, status: str | None = None) -> list[dict[str, Any]]:
        sessions = list(self._sessions.values())
        if status:
            sessions = [session for session in sessions if session.get("status") == status]
        return sorted(sessions, key=lambda session: session["created"], reverse=True)

    def _save(self, sid: str) -> None:
        path = self.store_dir / f"{sid}.json"
        path.write_text(
            json.dumps(self._sessions[sid], indent=2),
            encoding="utf-8",
        )
        self._set_private_mode(path, 0o600)

    def _load_all(self) -> None:
        for path in self.store_dir.glob("*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("session record must be a JSON object")
                sid = data.get("id")
                if not isinstance(sid, str) or not sid:
                    raise ValueError("session record is missing a valid id")
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                error_type = type(exc).__name__
                self.load_errors.append({"path": str(path), "error": error_type})
                logger.warning(
                    "Skipping invalid session record %s (%s)",
                    path.name,
                    error_type,
                )
                continue
            self._sessions[sid] = data
