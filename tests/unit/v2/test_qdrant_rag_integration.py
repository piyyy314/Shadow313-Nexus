from __future__ import annotations

# Ruff S101 is intentionally allowed in pytest assertion-based tests.
# ruff: noqa: S101

from types import SimpleNamespace

import pytest

from shadow313.tools.ai.nexusrag import NexusRAG
from shadow313.v2.rag.qdrant_store import QdrantVectorStore


class FakeStore:
    def __init__(self):
        self.collection = "test"
        self.client = SimpleNamespace(count=lambda **_: SimpleNamespace(count=1))
        self.records = []

    def _vector(self, values):
        if len(values) != 3 or not any(values):
            raise ValueError("bad vector")
        return [float(v) for v in values]

    def upsert(self, records):
        self.records.extend(records)

    def search(self, vector, limit=5, where=None):
        self.last_where = where
        return [{"id": self.records[0]["id"], "score": 0.9, "payload": self.records[0]["payload"]}]

    def close(self):
        pass


def test_qdrant_adapter_maps_nexus_ids_and_payload():
    store = FakeStore()
    adapter = QdrantVectorStore(store, lambda text: [1, 0, 0], "test-embedder")
    adapter.upsert("nexus-doc-1", "security finding", {"source": "test"})
    result = adapter.query("security", top_k=1)
    assert result[0]["id"] == "nexus-doc-1"
    assert result[0]["text"] == "security finding"
    assert result[0]["metadata"] == {"source": "test"}


def test_qdrant_adapter_rejects_invalid_embedding():
    adapter = QdrantVectorStore(FakeStore(), lambda text: [0, 0, 0], "test-embedder")
    with pytest.raises(ValueError):
        adapter.upsert("doc", "text", {})


def test_nexusrag_does_not_claim_success_without_engine():
    tool = NexusRAG()
    assert tool.initialize() is False
    assert tool.query("test")["status"] == "unavailable"


def test_nexusrag_delegates_to_canonical_rag_engine():
    class FakeRAG:
        kb = SimpleNamespace(query=lambda *args, **kwargs: [{"text": "context"}])
        def chat_with_context(self, query, namespace="general", top_k=5):
            return "grounded answer"
        def ingest_text(self, text, ns="general", meta=None):
            self.indexed = (text, ns, meta)

    rag = FakeRAG()
    tool = NexusRAG(rag_engine=rag)
    assert tool.initialize()
    assert tool.query("question")["result"] == "grounded answer"
    assert tool.index_knowledge("document")["result"]["indexed"] is True
    assert tool.retrieve_context("question")["result"][0]["text"] == "context"


def test_remote_qdrant_requires_tls_and_api_key(monkeypatch):
    from shadow313.v2.rag import qdrant_store

    monkeypatch.setattr(
        qdrant_store.QdrantStore,
        "connect",
        lambda **kwargs: FakeStore(),
    )
    with pytest.raises(ValueError, match="HTTPS"):
        QdrantVectorStore.connect(
            embedding_fn=lambda text: [1, 0, 0],
            embedding_model="test-embedder",
            url="http://qdrant.example:6333",
            api_key="test-key",
        )
    with pytest.raises(ValueError, match="API key"):
        QdrantVectorStore.connect(
            embedding_fn=lambda text: [1, 0, 0],
            embedding_model="test-embedder",
            url="https://qdrant.example",
        )


def test_qdrant_adapter_accepts_array_like_embedding():
    class ArrayLike:
        def tolist(self):
            return [1.0, 0.0, 0.0]

    store = FakeStore()
    adapter = QdrantVectorStore(store, lambda text: ArrayLike(), "test-embedder")
    adapter.upsert("nexus-doc-array", "array embedding", {})
    assert store.records[0]["vector"] == [1.0, 0.0, 0.0]



def test_low_level_qdrant_connection_enforces_tls_and_api_key():
    from shadow313.v2.rag.qdrant_adapter import QdrantStore

    with pytest.raises(ValueError, match="HTTPS"):
        QdrantStore.connect(url="http://qdrant.example:6333", api_key="test-key")
    with pytest.raises(ValueError, match="API key"):
        QdrantStore.connect(url="https://qdrant.example")
    with pytest.raises(ValueError, match="userinfo"):
        QdrantStore.connect(url="https://user:pass@qdrant.example", api_key="test-key")



def test_qdrant_metadata_filter_is_passed_to_backend_before_limit():
    store = FakeStore()
    adapter = QdrantVectorStore(store, lambda text: [1, 0, 0], "test-embedder")
    adapter.upsert("doc-filter", "filtered finding", {"source": "wanted"})
    adapter.query("finding", top_k=1, where={"source": "wanted"})
    assert store.last_where == {"source": "wanted"}


def test_nexusrag_rejects_unknown_namespace_without_writing():
    class FakeRAG:
        def __init__(self):
            self.writes = []
        def chat_with_context(self, query, namespace="general", top_k=5):
            return "answer"
        def ingest_text(self, text, ns="general", meta=None):
            self.writes.append((text, ns, meta))

    rag = FakeRAG()
    tool = NexusRAG(rag_engine=rag)
    assert tool.index_knowledge("document", namespace="custom")["status"] == "error"
    assert rag.writes == []


def test_nexusrag_converts_transport_failures_to_structured_errors():
    class UnavailableRAG:
        def chat_with_context(self, query, namespace="general", top_k=5):
            raise OSError("transport down")
        def ingest_text(self, text, ns="general", meta=None):
            raise OSError("transport down")
        kb = SimpleNamespace(
            query=lambda *args, **kwargs: (_ for _ in ()).throw(OSError("transport down"))
        )

    tool = NexusRAG(rag_engine=UnavailableRAG())
    assert tool.query("question")["status"] == "error"
    assert tool.index_knowledge("document")["status"] == "error"
    assert tool.retrieve_context("question")["status"] == "error"



def test_security_knowledge_base_isolates_failed_namespaces():
    from shadow313.v2.rag.rag_engine import SecurityKnowledgeBase

    class HealthyStore:
        backend = "qdrant"
        def query(self, question, top_k):
            return [{"id": "ok", "text": "healthy", "score": 0.8}]
        def count(self):
            return 1

    class FailedStore:
        backend = "qdrant"
        def query(self, question, top_k):
            raise OSError("transport unavailable")
        def count(self):
            return 0

    kb = SecurityKnowledgeBase.__new__(SecurityKnowledgeBase)
    kb._stores = {
        "cve": FailedStore(),
        "mitre": HealthyStore(),
    }
    kb._last_query_errors = {}
    results = kb.query_all("security", top_k=2)
    assert [item["text"] for item in results] == ["healthy"]
    assert kb._last_query_errors == {"cve": "OSError"}



def test_security_knowledge_base_stats_reports_failed_count_sources():
    from shadow313.v2.rag.rag_engine import SecurityKnowledgeBase

    class FailedStore:
        backend = "qdrant"
        def count(self):
            raise OSError("transport unavailable")

    kb = SecurityKnowledgeBase.__new__(SecurityKnowledgeBase)
    kb._stores = {"cve": FailedStore()}
    kb._last_query_errors = {}
    stats = kb.stats()
    assert stats["cve"] is None
    assert stats["count_errors"] == {"cve": "OSError"}
