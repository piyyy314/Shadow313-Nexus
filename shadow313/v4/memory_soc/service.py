"""Small integration facade; wire into existing API/orchestrator explicitly."""
from __future__ import annotations

from typing import Any, Sequence
from .agents import MemoryAwareSwarm
from .context import ContextBuilder
from .store import MemoryStore


class MemorySOCService:
    def __init__(self, database: str = "var/memory_soc.sqlite3"):
        self.memory = MemoryStore(database)
        self.context_builder = ContextBuilder(self.memory)
        self.swarm = MemoryAwareSwarm()

    def process(self, event: dict[str, Any], embedding: Sequence[float] | None = None) -> dict[str, Any]:
        # Retrieve before writing the current event to avoid self-matches.
        context = self.context_builder.build(event, embedding)
        result = self.swarm.run(event, context)
        self.memory.add_event(event, embedding)
        return result
