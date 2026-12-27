"""SQLite-backed event, vector, and entity-relationship memory.

Embeddings must be supplied by a real feature extractor/model. This module
never fabricates vectors or performs automated containment actions.
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Sequence


class MemoryStore:
    def __init__(self, database: str | Path = "var/memory_soc.sqlite3") -> None:
        self.database = str(database)
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with self._session() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    observed_at REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    tactic TEXT,
                    severity REAL NOT NULL,
                    payload_json TEXT NOT NULL,
                    embedding_json TEXT,
                    PRIMARY KEY(tenant_id, event_id)
                );
                CREATE INDEX IF NOT EXISTS idx_events_tenant_time
                    ON events(tenant_id, observed_at DESC);
                CREATE TABLE IF NOT EXISTS entity_events (
                    tenant_id TEXT NOT NULL,
                    entity_hash TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    PRIMARY KEY(tenant_id, entity_hash, event_id, role),
                    FOREIGN KEY(tenant_id, event_id) REFERENCES events(tenant_id, event_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_entity_history
                    ON entity_events(tenant_id, entity_hash);
            """)

    @contextmanager
    def _session(self):
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA journal_mode=WAL")
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _entity_hash(tenant_id: str, value: str) -> str:
        # Stable pseudonymous graph key; do not treat this as encryption.
        return hashlib.sha256((tenant_id + ":" + value).encode()).hexdigest()

    @staticmethod
    def _validate_embedding(embedding: Sequence[float] | None) -> list[float] | None:
        if embedding is None:
            return None
        vector = [float(v) for v in embedding]
        if not vector or len(vector) > 4096:
            raise ValueError("embedding must contain 1..4096 dimensions")
        if not all(math.isfinite(v) for v in vector):
            raise ValueError("embedding values must be finite")
        return vector

    def add_event(
        self,
        event: dict[str, Any],
        embedding: Sequence[float] | None = None,
    ) -> None:
        event_id = str(event.get("event_id") or "")
        tenant_id = str(event.get("tenant_id") or "")
        event_type = str(event.get("event_type") or "")
        if not event_id or not tenant_id or not event_type:
            raise ValueError("event_id, tenant_id, and event_type are required")
        vector = self._validate_embedding(embedding)
        severity = float(event.get("severity", 0.0))
        if not math.isfinite(severity) or not 0 <= severity <= 1:
            raise ValueError("severity must be between 0 and 1")

        safe_payload = {
            key: event[key] for key in
            ("event_id", "event_type", "tactic", "severity", "observed_at",
             "src_ip", "dst_ip", "host_id", "user_id", "sensor_id")
            if key in event
        }
        observed_at = float(event.get("observed_at", time.time()))
        if not math.isfinite(observed_at):
            raise ValueError("observed_at must be finite")

        with self._session() as db:
            db.execute(
                """INSERT OR IGNORE INTO events
                (event_id, tenant_id, observed_at, event_type, tactic, severity,
                 payload_json, embedding_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (event_id, tenant_id, observed_at, event_type, event.get("tactic"),
                 severity, json.dumps(safe_payload), json.dumps(vector) if vector else None),
            )
            for role, field in (("source", "src_ip"), ("destination", "dst_ip"),
                                ("host", "host_id"), ("user", "user_id")):
                value = event.get(field)
                if value:
                    db.execute(
                        "INSERT OR IGNORE INTO entity_events VALUES (?, ?, ?, ?)",
                        (tenant_id, self._entity_hash(tenant_id, str(value)), event_id, role),
                    )

    def entity_history(self, tenant_id: str, entity_id: str, limit: int = 25) -> list[dict[str, Any]]:
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        key = self._entity_hash(tenant_id, entity_id)
        with self._session() as db:
            rows = db.execute(
                """SELECT e.payload_json, e.observed_at, ee.role
                   FROM entity_events ee JOIN events e ON e.event_id=ee.event_id AND e.tenant_id=ee.tenant_id
                   WHERE ee.tenant_id=? AND ee.entity_hash=?
                   ORDER BY e.observed_at DESC LIMIT ?""",
                (tenant_id, key, limit),
            ).fetchall()
        return [{**json.loads(row["payload_json"]), "observed_at": row["observed_at"],
                 "entity_role": row["role"]} for row in rows]

    def similar_events(
        self, tenant_id: str, embedding: Sequence[float], limit: int = 5
    ) -> list[dict[str, Any]]:
        query = self._validate_embedding(embedding)
        if query is None:
            return []
        if not 1 <= limit <= 50:
            raise ValueError("limit must be between 1 and 50")
        qnorm = math.sqrt(sum(v * v for v in query))
        if qnorm == 0:
            return []
        with self._session() as db:
            rows = db.execute(
                "SELECT payload_json, embedding_json FROM events "
                "WHERE tenant_id=? AND embedding_json IS NOT NULL",
                (tenant_id,),
            ).fetchall()
        scored = []
        for row in rows:
            candidate = json.loads(row["embedding_json"])
            if len(candidate) != len(query):
                continue
            norm = math.sqrt(sum(v * v for v in candidate))
            if norm == 0:
                continue
            similarity = sum(a * b for a, b in zip(query, candidate)) / (qnorm * norm)
            scored.append((similarity, json.loads(row["payload_json"])))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [{"similarity": round(score, 6), **payload} for score, payload in scored[:limit]]
