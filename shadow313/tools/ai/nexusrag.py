from __future__ import annotations

"""NexusRAG tool façade over the canonical shadow313.v2.rag.RAGEngine."""

from typing import Any


class NexusRAG:
    name = "nexusrag"
    version = "6.1.0"
    category = "ai_native"
    description = "Retrieval-augmented generation over Shadow313 security knowledge"

    def __init__(self, ctx: Any = None, *, rag_engine: Any = None, ai_engine: Any = None):
        self.ctx = ctx
        self._rag = rag_engine
        self._ai = ai_engine
        self._initialized = False

    def initialize(self) -> bool:
        if self._rag is None:
            ai = self._ai or getattr(self.ctx, "ai_engine", None) or getattr(self.ctx, "ai", None)
            if ai is None or not callable(getattr(ai, "chat", None)):
                self._initialized = False
                return False
            from shadow313.v2.rag.rag_engine import RAGEngine

            self._rag = RAGEngine(ai)
        self._initialized = all(
            callable(getattr(self._rag, name, None))
            for name in ("chat_with_context", "ingest_text")
        )
        return self._initialized

    def status(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "category": self.category,
            "initialized": self._initialized,
            "backend": (
                self._rag.stats().get("backend")
                if self._initialized and callable(getattr(self._rag, "stats", None))
                else None
            ),
            "methods": ["query", "index_knowledge", "retrieve_context"],
        }

    def query(self, query: str, *, namespace: str = "general", top_k: int = 5) -> dict:
        if not self._initialized and not self.initialize():
            return {
                "tool": self.name,
                "status": "unavailable",
                "error": "AI engine or RAG engine is not configured",
            }
        if not isinstance(query, str) or not query.strip():
            return {
                "tool": self.name,
                "status": "error",
                "error": "query must be a non-empty string",
            }
        try:
            answer = self._rag.chat_with_context(query, namespace=namespace, top_k=top_k)
            return {"tool": self.name, "status": "ok", "result": answer}
        except Exception as exc:
            return {
                "tool": self.name,
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
            }

    def index_knowledge(
        self,
        text: str,
        *,
        namespace: str = "general",
        metadata: dict | None = None,
    ) -> dict:
        if not self._initialized and not self.initialize():
            return {
                "tool": self.name,
                "status": "unavailable",
                "error": "AI engine or RAG engine is not configured",
            }
        if not isinstance(text, str) or not text.strip():
            return {
                "tool": self.name,
                "status": "error",
                "error": "text must be a non-empty string",
            }
        if not isinstance(namespace, str) or namespace not in (
            "cve",
            "mitre",
            "owasp",
            "session",
            "general",
        ):
            return {
                "tool": self.name,
                "status": "error",
                "error": "namespace must be one of: cve, mitre, owasp, session, general",
            }
        if metadata is not None and not isinstance(metadata, dict):
            return {
                "tool": self.name,
                "status": "error",
                "error": "metadata must be an object",
            }
        try:
            self._rag.ingest_text(text, ns=namespace, meta=metadata)
            return {
                "tool": self.name,
                "status": "ok",
                "result": {"indexed": True, "namespace": namespace},
            }
        except Exception as exc:
            return {"tool": self.name, "status": "error", "error": f"{type(exc).__name__}: {exc}"}

    def retrieve_context(self, query: str, *, namespace: str | None = None, top_k: int = 5) -> dict:
        if not self._initialized and not self.initialize():
            return {
                "tool": self.name,
                "status": "unavailable",
                "error": "AI engine or RAG engine is not configured",
            }
        if not isinstance(query, str) or not query.strip():
            return {
                "tool": self.name,
                "status": "error",
                "error": "query must be a non-empty string",
            }
        try:
            results = self._rag.kb.query(query, top_k=top_k, namespace=namespace)
            return {"tool": self.name, "status": "ok", "result": results}
        except Exception as exc:
            return {"tool": self.name, "status": "error", "error": f"{type(exc).__name__}: {exc}"}

    def __repr__(self) -> str:
        return f"NexusRAG(initialized={self._initialized})"
