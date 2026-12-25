"""Persistent, authenticated event bus adapter for the Shadow313 platform."""
from __future__ import annotations

import hmac
import json
import os
import re
import sqlite3
import stat
from collections.abc import Iterator
from dataclasses import replace
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal

from .event_bus import FASTAPI_AVAILABLE, EventPublisher, PlatformEvent

_SENSITIVE_PAYLOAD_KEY = re.compile(r"(?:password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|authorization|cookie|private[_-]?key)", re.I)
_SENSITIVE_PAYLOAD_ASSIGNMENT = re.compile(r"""(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|authorization|cookie)\b(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)""")
_BEARER_PAYLOAD = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
_PRIVATE_KEY_PAYLOAD = re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", re.S)

def _redact_payload_text(value: str) -> str:
    value = _BEARER_PAYLOAD.sub("Bearer [REDACTED]", value)
    value = _SENSITIVE_PAYLOAD_ASSIGNMENT.sub(lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]", value)
    return _PRIVATE_KEY_PAYLOAD.sub("[REDACTED PRIVATE KEY]", value)

def _redact_payload(value: Any, *, depth: int = 0) -> Any:
    if depth > 20:
        raise ValueError("Event payload nesting exceeds 20 levels")
    if isinstance(value, dict):
        if len(value) > 5000:
            raise ValueError("Event payload object contains too many fields")
        return {str(key)[:256]: "[REDACTED]" if _SENSITIVE_PAYLOAD_KEY.search(str(key)) else _redact_payload(item, depth=depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        if len(value) > 5000:
            raise ValueError("Event payload array contains too many items")
        return [_redact_payload(item, depth=depth + 1) for item in value]
    if isinstance(value, str):
        return _redact_payload_text(value[:20_000])
    return value

DEFAULT_DB_PATH = "~/.shadow313/platform-events.sqlite3"
VALID_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


class SQLiteEventStore:
    """Thread-safe SQLite event store with WAL and bounded retention."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        max_events: int = 10_000,
    ) -> None:
        configured_path = (
            db_path
            if db_path is not None
            else os.environ.get("SHADOW313_EVENT_STORE_PATH") or DEFAULT_DB_PATH
        )
        configured_text = os.fspath(configured_path)
        if configured_text == DEFAULT_DB_PATH and os.environ.get("HOME"):
            configured_text = os.path.join(
                os.environ["HOME"], ".shadow313", "platform-events.sqlite3"
            )
        else:
            expanded = Path(configured_text).expanduser()
            if configured_text.startswith("~") and os.environ.get("HOME"):
                expanded = Path(
                    os.path.expandvars(
                        configured_text.replace("~", os.environ["HOME"], 1)
                    )
                )
            configured_text = os.fspath(expanded)
        requested_path = Path(os.path.abspath(configured_text))
        if requested_path.is_symlink():
            raise ValueError("Event database path must not be a symlink")
        parent = requested_path.parent
        missing_directories: list[Path] = []
        cursor = parent
        while not cursor.exists():
            missing_directories.append(cursor)
            cursor = cursor.parent
        if cursor.is_symlink() or not cursor.is_dir():
            raise ValueError("Event database parent must be a real directory")
        for directory in reversed(missing_directories):
            directory.mkdir(mode=0o700)
            directory.chmod(0o700)
        if parent.is_symlink() or not parent.is_dir():
            raise ValueError("Event database parent must be a real directory")
        resolved_parent = parent.resolve()
        if resolved_parent != parent:
            raise ValueError("Event database path must not traverse symlinked directories")
        if os.name == "posix":
            parent_metadata = parent.stat()
            private_home_dir = Path.home() / ".shadow313"
            if (
                parent == private_home_dir
                and hasattr(os, "getuid")
                and parent_metadata.st_uid == os.getuid()
                and parent_metadata.st_mode & 0o077
            ):
                parent.chmod(0o700)
                parent_metadata = parent.stat()
            if parent_metadata.st_mode & 0o077:
                raise ValueError("Event database directory permissions must be 0700 or stricter")
            if hasattr(os, "getuid") and parent_metadata.st_uid != os.getuid():
                raise ValueError("Event database directory must be owned by the current user")
            for ancestor in parent.parents:
                if ancestor == Path(ancestor.anchor):
                    continue
                ancestor_mode = ancestor.stat().st_mode
                if ancestor_mode & 0o022 and not ancestor_mode & stat.S_ISVTX:
                    raise ValueError("Event database path traverses a writable shared directory")
        self.path = resolved_parent / requested_path.name
        if self.path.is_symlink():
            raise ValueError("Event database path must not be a symlink")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(self.path, flags, 0o600)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError("Event database must be a regular file")
            if metadata.st_nlink > 1:
                raise ValueError("Event database must not have multiple hard links")
            if os.name == "posix":
                if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
                    raise ValueError("Event database must be owned by the current user")
                os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)
        self.max_events = max(1, int(max_events))
        self._initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(
            self.path,
            timeout=5.0,
            isolation_level=None,
        )
        try:
            connection.execute("PRAGMA busy_timeout=5000")
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS platform_events (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    event_json TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_platform_events_type "
                "ON platform_events(event_type)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_platform_events_severity "
                "ON platform_events(severity)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_platform_events_timestamp "
                "ON platform_events(timestamp)"
            )

    @staticmethod
    def _decode(rows: list[tuple[str]]) -> list[PlatformEvent]:
        events = []
        for (event_json,) in rows:
            data = json.loads(event_json)
            events.append(PlatformEvent(**data))
        return events

    def append(self, event: PlatformEvent) -> None:
        if not isinstance(event, PlatformEvent):
            raise TypeError("event must be a PlatformEvent")
        if event.severity not in VALID_SEVERITIES:
            raise ValueError("Invalid event severity")
        if not isinstance(event.event_type, str) or not 1 <= len(event.event_type) <= 128:
            raise ValueError("Invalid event type")
        if not isinstance(event.source, str) or not 1 <= len(event.source) <= 128:
            raise ValueError("Invalid event source")
        if not isinstance(event.payload, dict):
            raise ValueError("Event payload must be an object")
        safe_payload = _redact_payload(event.payload)
        try:
            payload_json = json.dumps(safe_payload, sort_keys=True, default=str, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("Event payload must contain finite JSON values") from exc
        if len(payload_json.encode("utf-8")) > 64 * 1024:
            raise ValueError("Event payload exceeds 64 KiB")
        safe_event = replace(event, payload=json.loads(payload_json))
        event_json = json.dumps(safe_event.to_dict(), sort_keys=True, default=str, allow_nan=False)
        if len(event_json.encode("utf-8")) > 64 * 1024:
            raise ValueError("Serialized event exceeds 64 KiB")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO platform_events
                    (event_id, event_type, severity, timestamp, event_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        safe_event.event_id,
                        safe_event.event_type,
                        safe_event.severity,
                        safe_event.timestamp,
                        event_json,
                    ),
                )
                connection.execute(
                    """
                    DELETE FROM platform_events
                    WHERE rowid NOT IN (
                        SELECT rowid FROM platform_events
                        ORDER BY rowid DESC LIMIT ?
                    )
                    """,
                    (self.max_events,),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def query(
        self,
        event_type: str | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> list[PlatformEvent]:
        """Filter and limit in SQLite before decoding event payloads."""
        bounded_limit = max(1, min(int(limit), 1000))
        if event_type and severity:
            query = (
                "SELECT event_json FROM platform_events "
                "WHERE event_type = ? AND severity = ? "
                "ORDER BY rowid DESC LIMIT ?"
            )
            parameters: tuple[str | int, ...] = (
                event_type, severity, bounded_limit
            )
        elif event_type:
            query = (
                "SELECT event_json FROM platform_events WHERE event_type = ? "
                "ORDER BY rowid DESC LIMIT ?"
            )
            parameters = (event_type, bounded_limit)
        elif severity:
            query = (
                "SELECT event_json FROM platform_events WHERE severity = ? "
                "ORDER BY rowid DESC LIMIT ?"
            )
            parameters = (severity, bounded_limit)
        else:
            query = (
                "SELECT event_json FROM platform_events "
                "ORDER BY rowid DESC LIMIT ?"
            )
            parameters = (bounded_limit,)
        with self._connection() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return list(reversed(self._decode(rows)))

    def aggregate_stats(self) -> dict[str, Any]:
        """Aggregate counts in SQLite without materializing event payloads."""
        with self._connection() as connection:
            total = connection.execute(
                "SELECT COUNT(*) FROM platform_events"
            ).fetchone()[0]
            severity_rows = connection.execute(
                "SELECT severity, COUNT(*) FROM platform_events GROUP BY severity"
            ).fetchall()
            type_rows = connection.execute(
                "SELECT event_type, COUNT(*) FROM platform_events GROUP BY event_type"
            ).fetchall()
        return {
            "total_events": int(total),
            "by_severity": {str(key): int(value) for key, value in severity_rows},
            "by_type": {str(key): int(value) for key, value in type_rows},
        }

    def get_all(self) -> list[PlatformEvent]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT event_json FROM platform_events ORDER BY rowid"
            ).fetchall()
        return self._decode(rows)

    def get_by_type(self, event_type: str) -> list[PlatformEvent]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT event_json FROM platform_events "
                "WHERE event_type = ? ORDER BY rowid",
                (event_type,),
            ).fetchall()
        return self._decode(rows)

    def get_by_severity(self, severity: str) -> list[PlatformEvent]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT event_json FROM platform_events "
                "WHERE severity = ? ORDER BY rowid",
                (severity,),
            ).fetchall()
        return self._decode(rows)

    def get_recent(self, n: int = 100) -> list[PlatformEvent]:
        limit = max(0, min(int(n), 1000))
        if limit == 0:
            return []
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT event_json FROM platform_events "
                "ORDER BY rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return list(reversed(self._decode(rows)))

    def clear(self) -> None:
        with self._connection() as connection:
            connection.execute("DELETE FROM platform_events")

    def __len__(self) -> int:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT COUNT(*) FROM platform_events"
            ).fetchone()
        return int(row[0])


class SecureEventPublisher(EventPublisher):
    """Persistent event publisher with authenticated REST endpoints."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        max_events: int = 10_000,
    ) -> None:
        super().__init__(store=SQLiteEventStore(db_path, max_events=max_events))

    def publish(self, event: PlatformEvent) -> None:
        if not isinstance(event, PlatformEvent):
            raise TypeError("event must be a PlatformEvent")
        if event.severity not in VALID_SEVERITIES:
            raise ValueError("Invalid event severity")
        if not isinstance(event.event_type, str) or not 1 <= len(event.event_type) <= 128 or any(ord(ch) < 32 for ch in event.event_type):
            raise ValueError("Invalid event type")
        if not isinstance(event.source, str) or not 1 <= len(event.source) <= 128 or any(ord(ch) < 32 for ch in event.source):
            raise ValueError("Invalid event source")
        if not isinstance(event.event_id, str) or not 1 <= len(event.event_id) <= 128:
            raise ValueError("Invalid event ID")
        if event.bind_id is not None and (not isinstance(event.bind_id, str) or len(event.bind_id) > 128):
            raise ValueError("Invalid bind ID")
        if not isinstance(event.payload, dict):
            raise ValueError("Event payload must be an object")
        safe_payload = _redact_payload(event.payload)
        try:
            payload_json = json.dumps(safe_payload, sort_keys=True, default=str, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("Event payload must contain finite JSON values") from exc
        if len(payload_json.encode("utf-8")) > 64 * 1024:
            raise ValueError("Event payload exceeds 64 KiB")
        safe_event = replace(event, payload=json.loads(payload_json))
        super().publish(safe_event)

    def publish_detection(
        self, source: str, technique_id: str, score: float, details: dict[str, Any],
        bind_id: str | None = None,
    ) -> PlatformEvent:
        event = super().publish_detection(source, technique_id, score, details, bind_id)
        return replace(event, payload=_redact_payload(event.payload))

    def get_events(
        self,
        event_type: str | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> list[PlatformEvent]:
        return self._store.query(event_type, severity, limit)

    def stats(self) -> dict[str, Any]:
        result = self._store.aggregate_stats()
        result["subscribers"] = {
            key: len(value) for key, value in self._subscribers.items()
        }
        return result

    def build_app(self) -> Any:
        """Build an API that requires an API key for all event data operations."""
        if not FASTAPI_AVAILABLE:
            raise RuntimeError("FastAPI not installed. Install fastapi and uvicorn")

        from fastapi import Depends, FastAPI, Header, HTTPException, Query

        app = FastAPI(
            title="Shadow313 NEXUS Persistent Event Bus",
            description="Authenticated SQLite-backed platform event service",
            version="4.0.0",
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
        )
        from shadow313.api.access import install_limits

        install_limits(app, max_bytes=64 * 1024)

        async def require_api_key(
            x_api_key: str | None = Header(default=None, alias="x-api-key"),
        ) -> bool:
            expected = os.environ.get("SHADOW313_EVENT_BUS_API_KEY", "").strip()
            provided = (x_api_key or "").strip()
            if not expected:
                raise HTTPException(
                    status_code=503,
                    detail="Event bus API is disabled: API key is not configured",
                )
            if not provided or not hmac.compare_digest(provided, expected):
                raise HTTPException(status_code=401, detail="Invalid event bus API key")
            return True

        @app.get("/api/events")
        def get_events(
            event_type: str | None = Query(default=None, max_length=128),
            severity: Literal["INFO", "MEDIUM", "HIGH", "CRITICAL"] | None = Query(
                default=None
            ),
            limit: int = Query(default=100, ge=1, le=1000),
            _: bool = Depends(require_api_key),
        ):
            events = self.get_events(event_type, severity, limit)
            return {
                "events": [event.to_dict() for event in events],
                "count": len(events),
            }

        @app.get("/api/events/stats")
        def get_stats(
            _: bool = Depends(require_api_key),
        ):
            return self.stats()

        @app.post("/api/events/publish")
        def publish_event(
            body: dict,
            _: bool = Depends(require_api_key),
        ):
            if len(json.dumps(body, default=str).encode("utf-8")) > 64 * 1024:
                raise HTTPException(
                    status_code=413,
                    detail="Event payload exceeds 64 KiB",
                )
            allowed_fields = {"event_type", "source", "severity", "payload", "bind_id"}
            unknown_fields = set(body) - allowed_fields
            if unknown_fields:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Unsupported event fields: {', '.join(sorted(unknown_fields))}"
                    ),
                )
            event_type = body.get("event_type", "generic")
            source = body.get("source", "api")
            severity = str(body.get("severity", "INFO")).upper()
            payload = body.get("payload", {})
            if (
                not isinstance(event_type, str)
                or not 1 <= len(event_type) <= 128
                or any(ord(character) < 32 for character in event_type)
            ):
                raise HTTPException(status_code=422, detail="Invalid event_type")
            if (
                not isinstance(source, str)
                or not 1 <= len(source) <= 128
                or any(ord(character) < 32 for character in source)
            ):
                raise HTTPException(status_code=422, detail="Invalid source")
            if severity not in VALID_SEVERITIES:
                raise HTTPException(status_code=422, detail="Invalid severity")
            if not isinstance(payload, dict):
                raise HTTPException(
                    status_code=422,
                    detail="Event payload must be an object",
                )

            bind_id = body.get("bind_id")
            if bind_id is not None and (
                not isinstance(bind_id, str) or len(bind_id) > 128
            ):
                raise HTTPException(status_code=422, detail="Invalid bind_id")

            event = PlatformEvent(
                event_type=event_type,
                source=source,
                severity=severity,
                payload=payload,
                bind_id=bind_id,
            )
            self.publish(event)
            return {
                "status": "published",
                "event_id": event.event_id,
                "persisted": True,
            }

        @app.get("/api/health")
        def health():
            return {
                "status": "healthy",
                "platform": "Shadow313 NEXUS",
                "version": "4.0.0",
                "events_stored": len(self._store),
                "persistence": "sqlite-wal",
                "event_api_authentication": "required",
            }

        self._app = app
        return app

    def serve(self, host: str = "127.0.0.1", port: int = 8000) -> None:
        """Start the persistent event API on loopback by default."""
        app = self.build_app()
        import uvicorn

        uvicorn.run(app, host=host, port=port)


# Public alias used by the package initializer.
EventStore = SQLiteEventStore
