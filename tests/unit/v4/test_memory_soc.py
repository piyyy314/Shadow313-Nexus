from __future__ import annotations

import pytest

from shadow313.v4.memory_soc import MemorySOCService, MemoryStore, WeightedConsensus


def test_persistent_entity_history_and_tenant_isolation(tmp_path):
    db = tmp_path / "memory.sqlite3"
    store = MemoryStore(db)
    store.add_event({"event_id": "e1", "tenant_id": "tenant-a", "event_type": "login",
                     "src_ip": "192.0.2.10", "severity": 0.4, "tactic": "credential_access"})
    assert len(store.entity_history("tenant-a", "192.0.2.10")) == 1
    assert store.entity_history("tenant-b", "192.0.2.10") == []
    store.add_event({"event_id": "e1", "tenant_id": "tenant-b", "event_type": "probe",
                     "src_ip": "192.0.2.10", "severity": 0.2})
    assert len(store.entity_history("tenant-a", "192.0.2.10")) == 1
    assert len(store.entity_history("tenant-b", "192.0.2.10")) == 1
    reopened = MemoryStore(db)
    assert len(reopened.entity_history("tenant-a", "192.0.2.10")) == 1


def test_vector_search_is_cosine_ranked_and_tenant_scoped(tmp_path):
    store = MemoryStore(tmp_path / "vectors.sqlite3")
    store.add_event({"event_id": "a", "tenant_id": "t1", "event_type": "scan"},
                    [1.0, 0.0])
    store.add_event({"event_id": "b", "tenant_id": "t1", "event_type": "login"},
                    [0.0, 1.0])
    store.add_event({"event_id": "c", "tenant_id": "t2", "event_type": "other"},
                    [1.0, 0.0])
    results = store.similar_events("t1", [0.9, 0.1])
    assert results[0]["event_id"] == "a"
    assert len(results) == 2


def test_invalid_embedding_rejected(tmp_path):
    store = MemoryStore(tmp_path / "vectors.sqlite3")
    with pytest.raises(ValueError):
        store.add_event({"event_id": "x", "tenant_id": "t", "event_type": "test"}, [float("nan")])


def test_swarm_uses_memory_and_does_not_auto_contain(tmp_path):
    service = MemorySOCService(str(tmp_path / "soc.sqlite3"))
    event = {"event_id": "e1", "tenant_id": "t", "event_type": "login",
             "src_ip": "198.51.100.2", "severity": 0.9, "tactic": "credential_access"}
    first = service.process(event, [1.0, 0.0])
    second = service.process({**event, "event_id": "e2"}, [1.0, 0.0])
    assert first["consensus"]["automated_containment"] is False
    assert second["memory_context"]["history_count"] == 1
    assert second["memory_context"]["similar_count"] == 1


def test_consensus_feedback_is_bounded():
    consensus = WeightedConsensus()
    for _ in range(100):
        consensus.apply_feedback("hunter", True)
    assert consensus.weights["hunter"] <= 3.0
    with pytest.raises(ValueError):
        consensus.apply_feedback("hunter", True, 0.5)
