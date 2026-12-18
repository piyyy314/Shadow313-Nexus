"""Unit tests — shadow313.v4.ledger.ledger_engine"""
import hashlib
import json
import pytest
from shadow313.v4.ledger.ledger_engine import (
    VectorClock,
    MerkleTree,
    LedgerEntry,
    EpochCheckpoint,
    LedgerSyncEngine,
    LedgerSigningError,
)


class TestVectorClock:
    def test_tick_increments_own_node(self):
        vc = VectorClock("node-1", ["node-1", "node-2"])
        snapshot = vc.tick()
        assert snapshot["node-1"] == 1

    def test_tick_multiple_times(self):
        vc = VectorClock("node-1", ["node-1", "node-2"])
        vc.tick()
        vc.tick()
        snapshot = vc.tick()
        assert snapshot["node-1"] == 3

    def test_update_merges_clocks(self):
        vc = VectorClock("node-1", ["node-1", "node-2"])
        vc.update({"node-1": 0, "node-2": 5})
        snapshot = vc.snapshot()
        assert snapshot["node-2"] == 5

    def test_dominates_when_all_greater(self):
        vc = VectorClock("node-1", ["node-1", "node-2"])
        vc._clock = {"node-1": 5, "node-2": 5}
        other = {"node-1": 3, "node-2": 3}
        assert vc.dominates(other) is True

    def test_not_dominates_when_equal(self):
        vc = VectorClock("node-1", ["node-1", "node-2"])
        vc._clock = {"node-1": 3, "node-2": 3}
        other = {"node-1": 3, "node-2": 3}
        assert vc.dominates(other) is False

    def test_concurrent_when_neither_dominates(self):
        vc = VectorClock("node-1", ["node-1", "node-2"])
        vc._clock = {"node-1": 5, "node-2": 1}
        other = {"node-1": 1, "node-2": 5}
        assert vc.concurrent_with(other) is True

    def test_snapshot_returns_copy(self):
        vc = VectorClock("node-1", ["node-1"])
        s1 = vc.snapshot()
        vc.tick()
        s2 = vc.snapshot()
        assert s1["node-1"] != s2["node-1"]


class TestMerkleTree:
    def test_root_deterministic(self):
        entries = [b"entry1", b"entry2", b"entry3"]
        t1 = MerkleTree(entries)
        t2 = MerkleTree(entries)
        assert t1.root == t2.root

    def test_root_changes_with_different_entries(self):
        t1 = MerkleTree([b"entry1", b"entry2"])
        t2 = MerkleTree([b"entry1", b"entry3"])
        assert t1.root != t2.root

    def test_empty_tree_has_root(self):
        t = MerkleTree([])
        assert t.root != ""
        assert len(t.root) == 64  # SHA-256 hex

    def test_single_entry_tree(self):
        t = MerkleTree([b"single"])
        assert t.root != ""

    def test_proof_generated(self):
        entries = [b"e1", b"e2", b"e3", b"e4"]
        t = MerkleTree(entries)
        proof = t.proof(0)
        assert isinstance(proof, list)

    def test_proof_verification(self):
        entries = [b"entry1", b"entry2", b"entry3", b"entry4"]
        t = MerkleTree(entries)
        for i in range(len(entries)):
            proof    = t.proof(i)
            verified = t.verify(entries[i], i, proof)
            assert verified is True

    def test_wrong_data_fails_verification(self):
        entries = [b"entry1", b"entry2"]
        t = MerkleTree(entries)
        proof = t.proof(0)
        assert t.verify(b"wrong_data", 0, proof) is False

    def test_large_tree(self):
        entries = [f"entry_{i}".encode() for i in range(100)]
        t = MerkleTree(entries)
        assert t.root != ""
        # Verify a few entries
        for i in [0, 25, 50, 99]:
            proof = t.proof(i)
            assert t.verify(entries[i], i, proof) is True


class TestLedgerEntry:
    def _make_entry(self, seq: int = 1) -> LedgerEntry:
        return LedgerEntry(
            entry_id     = f"entry-{seq}",
            sequence     = seq,
            epoch        = 1,
            key          = "test_key",
            payload      = {"value": seq},
            payload_hash = "abc123",
            vector_clock = {"node-1": seq},
            node_id      = "node-1",
            timestamp_ms = 1000 + seq,
        )

    def test_to_bytes_deterministic(self):
        e = self._make_entry()
        b1 = e.to_bytes()
        b2 = e.to_bytes()
        assert b1 == b2

    def test_compute_hash_deterministic(self):
        e = self._make_entry()
        h1 = e.compute_hash()
        h2 = e.compute_hash()
        assert h1 == h2

    def test_different_entries_different_hashes(self):
        e1 = self._make_entry(1)
        e2 = self._make_entry(2)
        assert e1.compute_hash() != e2.compute_hash()

    def test_to_dict(self):
        e = self._make_entry()
        d = e.to_dict()
        assert d["entry_id"]   == "entry-1"
        assert d["sequence"]   == 1
        assert d["key"]        == "test_key"
        assert d["node_id"]    == "node-1"

    def test_hash_is_sha256_hex(self):
        e = self._make_entry()
        h = e.compute_hash()
        assert len(h) == 64
        assert all(c in "0123456789abcdef" for c in h)


class TestLedgerSyncEngine:
    def _make_engine(self, tmp_path) -> LedgerSyncEngine:
        return LedgerSyncEngine(
            node_id    = "test-node",
            peer_nodes = ["peer-1", "peer-2"],
            ledger_dir = str(tmp_path / "ledger"),
            signing_mode = "hmac",  # legacy semantics; DW-1 tested separately
        )

    def test_append_entry(self, tmp_path):
        engine = self._make_engine(tmp_path)
        entry  = engine.append("test_key", {"value": 42})
        assert entry.sequence == 1
        assert entry.key      == "test_key"
        assert entry.node_id  == "test-node"

    def test_sequence_increments(self, tmp_path):
        engine = self._make_engine(tmp_path)
        e1 = engine.append("key1", {"v": 1})
        e2 = engine.append("key2", {"v": 2})
        e3 = engine.append("key3", {"v": 3})
        assert e1.sequence == 1
        assert e2.sequence == 2
        assert e3.sequence == 3

    def test_get_entry_by_sequence(self, tmp_path):
        engine = self._make_engine(tmp_path)
        engine.append("key1", {"v": 1})
        engine.append("key2", {"v": 2})
        entry = engine.get_entry(1)
        assert entry is not None
        assert entry.key == "key1"

    def test_get_nonexistent_entry(self, tmp_path):
        engine = self._make_engine(tmp_path)
        assert engine.get_entry(999) is None

    def test_query_by_key(self, tmp_path):
        engine = self._make_engine(tmp_path)
        engine.append("key_a", {"v": 1})
        engine.append("key_b", {"v": 2})
        engine.append("key_a", {"v": 3})
        results = engine.query("key_a")
        assert len(results) == 2
        assert all(e.key == "key_a" for e in results)

    def test_epoch_close_creates_checkpoint(self, tmp_path):
        engine = self._make_engine(tmp_path)
        engine.append("key1", {"v": 1})
        engine.append("key2", {"v": 2})
        cp = engine.force_epoch_close()
        assert cp is not None
        assert cp.merkle_root != ""
        assert cp.entry_count == 2

    def test_merkle_inclusion_verification(self, tmp_path):
        engine = self._make_engine(tmp_path)
        entry  = engine.append("key1", {"v": 1})
        engine.force_epoch_close()
        result = engine.verify_merkle_inclusion(entry)
        assert result["verified"] is True
        assert result["roots_match"] is True

    def test_conflict_resolution_lww(self, tmp_path):
        engine = self._make_engine(tmp_path)
        e1 = LedgerEntry(
            entry_id="e1", sequence=1, epoch=1, key="k",
            payload={"v":1}, payload_hash="h1",
            vector_clock={"node-1":1}, node_id="node-1", timestamp_ms=1000,
        )
        e2 = LedgerEntry(
            entry_id="e2", sequence=2, epoch=1, key="k",
            payload={"v":2}, payload_hash="h2",
            vector_clock={"node-1":2}, node_id="node-2", timestamp_ms=2000,
        )
        winner = engine.resolve_conflict(e1, e2)
        assert winner.entry_id == "e2"  # Higher timestamp wins

    def test_conflict_resolution_vector_clock(self, tmp_path):
        engine = self._make_engine(tmp_path)
        e1 = LedgerEntry(
            entry_id="e1", sequence=1, epoch=1, key="k",
            payload={"v":1}, payload_hash="h1",
            vector_clock={"node-1":5, "node-2":5}, node_id="node-1", timestamp_ms=1000,
        )
        e2 = LedgerEntry(
            entry_id="e2", sequence=2, epoch=1, key="k",
            payload={"v":2}, payload_hash="h2",
            vector_clock={"node-1":3, "node-2":3}, node_id="node-2", timestamp_ms=1000,
        )
        winner = engine.resolve_conflict(e1, e2)
        assert winner.entry_id == "e1"  # e1 dominates e2

    def test_conflict_resolution_node_id_tiebreak(self, tmp_path):
        engine = self._make_engine(tmp_path)
        e1 = LedgerEntry(
            entry_id="e1", sequence=1, epoch=1, key="k",
            payload={"v":1}, payload_hash="h1",
            vector_clock={"node-1":1, "node-2":1}, node_id="aaa-node", timestamp_ms=1000,
        )
        e2 = LedgerEntry(
            entry_id="e2", sequence=2, epoch=1, key="k",
            payload={"v":2}, payload_hash="h2",
            vector_clock={"node-1":1, "node-2":1}, node_id="zzz-node", timestamp_ms=1000,
        )
        winner = engine.resolve_conflict(e1, e2)
        assert winner.node_id == "aaa-node"  # Lowest lexicographic node_id

    def test_diagnose(self, tmp_path):
        engine = self._make_engine(tmp_path)
        engine.append("key1", {"v": 1})
        diag = engine.diagnose()
        assert diag["node_id"]      == "test-node"
        assert diag["total_entries"]== 1
        assert "current_epoch"      in diag

    def test_resync_within_limit(self, tmp_path):
        engine = self._make_engine(tmp_path)
        for i in range(5):
            engine.append(f"key_{i}", {"v": i})
        result = engine.resync(from_epoch=1, source_entries=[])
        assert result["status"] == "OK"

    def test_resync_exceeds_limit_manual_gate(self, tmp_path):
        engine = self._make_engine(tmp_path)
        # Simulate large divergence
        engine._current_epoch = 20
        result = engine.resync(from_epoch=1, source_entries=[])
        assert result["status"] == "MANUAL_GATE"

    def test_snapshot_restore_validation(self, tmp_path):
        engine = self._make_engine(tmp_path)
        engine.append("key1", {"v": 1})
        # Valid: snapshot_max_seq <= lowest_uncommitted
        assert engine.validate_snapshot_restore(0) is True

    def test_snapshot_restore_conflict_raises(self, tmp_path):
        engine = self._make_engine(tmp_path)
        engine.append("key1", {"v": 1})
        # Invalid: snapshot_max_seq > lowest_uncommitted
        with pytest.raises(ValueError, match="SNAPSHOT_SEQUENCE_CONFLICT"):
            engine.validate_snapshot_restore(999)

    def test_freeze_blocks_writes(self, tmp_path):
        engine = self._make_engine(tmp_path)
        engine.freeze(duration_sec=1)
        with pytest.raises(RuntimeError, match="frozen"):
            engine.append("key1", {"v": 1})
        engine.unfreeze()

    def test_unfreeze_allows_writes(self, tmp_path):
        engine = self._make_engine(tmp_path)
        engine.freeze(duration_sec=100)
        engine.unfreeze()
        entry = engine.append("key1", {"v": 1})
        assert entry is not None

    def test_stats(self, tmp_path):
        engine = self._make_engine(tmp_path)
        engine.append("key1", {"v": 1})
        stats = engine.stats()
        assert stats["node_id"]       == "test-node"
        assert stats["total_entries"] == 1
        assert stats["total_writes"]  == 1
        assert stats["quorum_size"]   == 2  # (3 nodes) // 2 + 1

    def test_health_check(self, tmp_path):
        engine = self._make_engine(tmp_path)
        health = engine.health_check()
        assert health["status"] == "healthy"
        assert "epoch" in health
        assert "quorum" in health

    def test_entry_hash_chain(self, tmp_path):
        """Verify that entries form a hash chain (prev_hash links)."""
        engine = self._make_engine(tmp_path)
        e1 = engine.append("key1", {"v": 1})
        e2 = engine.append("key2", {"v": 2})
        assert e2.prev_hash == e1.compute_hash()

    def test_payload_hash_computed(self, tmp_path):
        engine = self._make_engine(tmp_path)
        entry  = engine.append("key1", {"value": "test"})
        assert entry.payload_hash != ""
        assert len(entry.payload_hash) == 64  # SHA-256 hex

    def test_vector_clock_in_entry(self, tmp_path):
        engine = self._make_engine(tmp_path)
        entry  = engine.append("key1", {"v": 1})
        assert "test-node" in entry.vector_clock
        assert entry.vector_clock["test-node"] >= 1

# ── Issue #222: fail-closed signing ──────────────────────────────────────────

class _StubKey:
    """Deterministic signer with the HardenedKeyInfrastructure contract:
    sign(message, use_hedged_mode=) -> (signature_hex, chain_value)."""

    def __init__(self, fail=False):
        self.fail = fail

    def sign(self, message, use_hedged_mode=True):
        if self.fail:
            raise RuntimeError("stub signer exploded")
        return hashlib.sha3_256(b"stub-key" + message).hexdigest(), "chain"

    def verify(self, message, signature, use_hedged_mode=False):
        expected = hashlib.sha3_256(b"stub-key" + message).hexdigest()
        return signature == expected


class TestFailClosedSigning:
    """The six tests from the issue #222 packet."""

    def _make_engine(self, tmp_path, **kwargs) -> LedgerSyncEngine:
        kwargs.setdefault("signing_mode", "hmac")
        return LedgerSyncEngine(
            node_id    = "test-node",
            peer_nodes = ["peer-1", "peer-2"],
            ledger_dir = str(tmp_path / "ledger"),
            **kwargs,
        )

    def test_stub_key_signed_correct_label_verifies(self, tmp_path):
        engine = self._make_engine(tmp_path, signing_key=_StubKey())
        entry = engine.append("key1", {"v": 1})
        assert entry.signature_status == "SIGNED"
        assert entry.signature_algorithm == "HMAC-SHA3-256"
        assert "ML-DSA" not in entry.signature_algorithm
        assert entry.signature != ""
        verdict = engine.verify_entry(entry)
        assert verdict["verified"] is True
        assert verdict["signature_status"] == "SIGNED"
        # State is exported, not hidden.
        exported = entry.to_dict()
        assert exported["signature_status"] == "SIGNED"
        assert exported["signature_algorithm"] == "HMAC-SHA3-256"

    def test_tampered_payload_or_signature_fails_verification(self, tmp_path):
        engine = self._make_engine(tmp_path, signing_key=_StubKey())
        entry = engine.append("key1", {"v": 1})
        assert engine.verify_entry(entry)["verified"] is True

        entry.payload_hash = hashlib.sha3_256(b"forged").hexdigest()
        assert engine.verify_entry(entry)["verified"] is False

        entry2 = engine.append("key2", {"v": 2})
        entry2.signature = "0" * 64
        assert engine.verify_entry(entry2)["verified"] is False

    def test_sign_failure_raises_nothing_committed(self, tmp_path):
        engine = self._make_engine(tmp_path, signing_key=_StubKey())
        engine.append("key1", {"v": 1})
        sequence_before = engine.stats()["sequence"]
        entries_before = engine.stats()["total_entries"]
        writes_before = engine.stats()["total_writes"]
        clock_before = dict(engine._vclock._clock)

        engine._signing_key = _StubKey(fail=True)
        with pytest.raises(LedgerSigningError):
            engine.append("key2", {"v": 2})

        stats = engine.stats()
        assert stats["sequence"] == sequence_before       # not consumed
        assert stats["total_entries"] == entries_before   # not appended
        assert stats["total_writes"] == writes_before     # not counted
        assert engine._vclock._clock == clock_before      # tick rolled back
        assert stats["signing"]["signing_failures"] == 1
        # Nothing persisted for the failed sequence.
        epoch_dir = tmp_path / "ledger" / "epoch_000001"
        persisted = sorted(p.name for p in epoch_dir.glob("entry_*.json"))
        assert persisted == ["entry_0000000001.json"]

    def test_resync_rejects_legacy_and_unverifiable(self, tmp_path):
        engine = self._make_engine(tmp_path, signing_key=_StubKey())
        good = engine.append("key1", {"v": 1})

        # Pre-fix style entry: plain SHA3-256 hash in the signature field,
        # no status fields (as old to_dict exports looked).
        legacy = LedgerEntry(
            entry_id="legacy-1", sequence=90, epoch=1, key="old",
            payload={"v": 0},
            payload_hash=hashlib.sha3_256(b"{}").hexdigest(),
            vector_clock={"test-node": 1}, node_id="test-node",
            timestamp_ms=1,
        )
        legacy.signature = hashlib.sha3_256(
            legacy.to_bytes() + b"test-node").hexdigest()
        legacy_dict = legacy.to_dict()
        del legacy_dict["signature_status"]
        del legacy_dict["signature_algorithm"]

        # Claims SIGNED but the signature does not verify.
        forged = dict(good.to_dict())
        forged["entry_id"] = "forged-1"
        forged["signature"] = "f" * 64

        result = engine.resync(
            from_epoch=1,
            source_entries=[good.to_dict(), legacy_dict, forged],
        )
        assert result["status"] == "OK"
        assert result["imported"] == 1          # only the verifiable entry
        assert result["rejected"] == 2
        reasons = {r["entry_id"]: r["reason"] for r in result["rejections"]}
        assert "LEGACY_HASH" in reasons["legacy-1"]
        assert "does not verify" in reasons["forged-1"]
        assert engine.stats()["signing"]["resync_rejected"] == 2

    def test_key_failure_raises_at_init_allow_unsigned_is_unsigned(
            self, tmp_path, monkeypatch):
        import shadow313.v4.ledger.ledger_engine as le

        def _boom(*args, **kwargs):
            raise RuntimeError("key infra down")

        monkeypatch.setattr(le, "PersistentHmacSigner", _boom)

        with pytest.raises(LedgerSigningError):
            self._make_engine(tmp_path)

        engine = self._make_engine(tmp_path, allow_unsigned=True)
        entry = engine.append("key1", {"v": 1})
        assert entry.signature_status == "UNSIGNED"
        assert entry.signature == ""
        assert engine.verify_entry(entry)["verified"] is False
        health = engine.health_check()
        assert health["status"] == "degraded-unsigned"
        assert health["signing"]["entries_by_status"]["UNSIGNED"] == 1
        assert engine.stats()["signing"]["allow_unsigned"] is True

    def test_no_hash_ever_presented_as_signature(self, tmp_path):
        """Regression: a 64-hex signature must never be the plain hash of
        the signed bytes, and never labelled ML-DSA-65."""
        engine = self._make_engine(tmp_path)  # real PersistentHmacSigner
        for i in range(3):
            entry = engine.append(f"key{i}", {"v": i})
            plain_hash = hashlib.sha3_256(
                entry.to_bytes() + entry.node_id.encode()).hexdigest()
            assert entry.signature != plain_hash
            assert entry.signature_status == "SIGNED"
            assert "ML-DSA" not in entry.signature_algorithm
            assert engine.verify_entry(entry)["verified"] is True
        signing = engine.stats()["signing"]
        assert signing["entries_by_status"]["SIGNED"] == 3
        assert signing["entries_by_status"]["LEGACY_HASH"] == 0
