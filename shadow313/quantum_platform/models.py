"""Typed contracts shared by the quantum platform subsystem."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class JobState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class AlgorithmPlan:
    goal: str
    algorithm: str
    circuit_kind: str
    parameters: dict[str, Any] = field(default_factory=dict)
    explanation: str = ""
    implementation_status: str = "implemented"


@dataclass(frozen=True)
class ExecutionResult:
    backend: str
    execution_mode: str
    shots: int
    counts: dict[str, int]
    job_id: str
    metadata: dict[str, Any] = field(default_factory=dict)
