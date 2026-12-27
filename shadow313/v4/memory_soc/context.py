"""Build a bounded, tenant-scoped context pack for reasoning agents."""
from __future__ import annotations

from typing import Any, Sequence
from .store import MemoryStore


class ContextBuilder:
    def __init__(self, memory: MemoryStore, history_limit: int = 25, similar_limit: int = 5):
        self.memory = memory
        self.history_limit = history_limit
        self.similar_limit = similar_limit

    def build(self, event: dict[str, Any], embedding: Sequence[float] | None = None) -> dict[str, Any]:
        tenant_id = str(event.get("tenant_id") or "")
        if not tenant_id:
            raise ValueError("tenant_id is required for isolated memory retrieval")
        entity = event.get("src_ip") or event.get("host_id") or event.get("user_id")
        history = self.memory.entity_history(tenant_id, str(entity), self.history_limit) if entity else []
        similar = self.memory.similar_events(tenant_id, embedding, self.similar_limit) if embedding else []
        return {
            "tenant_id": tenant_id,
            "entity_history": history,
            "similar_events": similar,
            "history_count": len(history),
            "similar_count": len(similar),
            "memory_available": bool(history or similar),
        }
