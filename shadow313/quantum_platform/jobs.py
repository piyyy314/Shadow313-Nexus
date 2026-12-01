"""Durable local SQLite job state for asynchronous quantum execution."""

from __future__ import annotations

import datetime
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_ALLOWED_TRANSITIONS = {
    "queued": {"running", "cancelled", "failed"},
    "running": {"completed", "cancelled", "failed"},
    "completed": set(),
    "failed": set(),
    "cancelled": set(),
}


class JobStateError(RuntimeError):
    """Raised when a job transition is invalid or a job is missing."""


class JobStore:
    def __init__(self, database: str | Path = "~/.shadow313/quantum/jobs.sqlite3"):
        self.path = Path(database).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS quantum_jobs (
                    job_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    goal TEXT NOT NULL,
                    backend TEXT NOT NULL,
                    shots INTEGER NOT NULL,
                    task_id TEXT,
                    result_json TEXT,
                    error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
        if os.name == "posix":
            self.path.chmod(0o600)

    @staticmethod
    def _now() -> str:
        return datetime.datetime.now(datetime.UTC).isoformat()

    def create(self, goal: str, backend: str, shots: int) -> dict[str, Any]:
        if not goal.strip() or len(goal) > 2000:
            raise ValueError("Goal must contain 1 to 2000 characters.")
        if not 1 <= shots <= 100_000:
            raise ValueError("shots must be between 1 and 100000.")
        job_id = str(uuid.uuid4())
        now = self._now()
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO quantum_jobs
                    (job_id, state, goal, backend, shots, created_at, updated_at)
                VALUES (?, 'queued', ?, ?, ?, ?, ?)
                """,
                (job_id, goal, backend, shots, now, now),
            )
        return self.get(job_id)

    def set_task_id(self, job_id: str, task_id: str) -> None:
        with self._connection() as connection:
            cursor = connection.execute(
                "UPDATE quantum_jobs SET task_id = ?, updated_at = ? WHERE job_id = ?",
                (task_id, self._now(), job_id),
            )
            if cursor.rowcount != 1:
                raise JobStateError(f"Unknown quantum job: {job_id}")

    def transition(
        self,
        job_id: str,
        state: str,
        *,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT state FROM quantum_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
            if row is None:
                raise JobStateError(f"Unknown quantum job: {job_id}")
            current = row["state"]
            if state not in _ALLOWED_TRANSITIONS.get(current, set()):
                raise JobStateError(f"Invalid quantum job transition: {current} -> {state}")
            result_json = (
                json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False)
                if result is not None
                else None
            )
            connection.execute(
                """
                UPDATE quantum_jobs
                SET state = ?, result_json = COALESCE(?, result_json),
                    error = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (state, result_json, error, self._now(), job_id),
            )
        return self.get(job_id)

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise ValueError("Job history limit must be between 1 and 500.")
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM quantum_jobs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        jobs = []
        for row in rows:
            value = dict(row)
            value["result"] = (
                json.loads(value.pop("result_json"))
                if value["result_json"]
                else None
            )
            jobs.append(value)
        return jobs

    def get(self, job_id: str) -> dict[str, Any]:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM quantum_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        if row is None:
            raise JobStateError(f"Unknown quantum job: {job_id}")
        value = dict(row)
        value["result"] = json.loads(value.pop("result_json")) if value["result_json"] else None
        return value
