"""Regression tests for honest and persistent ledger authentication semantics."""

import os
import stat

import pytest

from shadow313.v4.ledger.ledger_engine import LedgerEntry, LedgerSyncEngine


def make_engine(path):
    # HMAC authentication semantics; DW-1 ML-DSA in test_dw1_ml_dsa.py.
    return LedgerSyncEngine(
        node_id="ledger-node",
        peer_nodes=["peer-1", "peer-2"],
        ledger_dir=str(path),
        signing_mode="hmac",
    )


def test_local_hmac_key_persists_across_engine_restarts(tmp_path, monkeypatch):
    monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
    ledger_dir = tmp_path / "ledger"
    first = make_engine(ledger_dir)
    entry = first.append("security.event", {"kind": "test"})

    assert entry.signature_algorithm == "HMAC-SHA3-256"
    assert entry.signature_status == "SIGNED"  # combined #242+#255 semantics
    assert first.verify_entry_authentication(entry)["verified"] is True

    second = make_engine(ledger_dir)
    verification = second.verify_entry_authentication(entry)

    assert verification["verified"] is True
    assert verification["authentication_scope"] == "local_only"


@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode semantics required")
def test_local_hmac_key_is_owner_only(tmp_path, monkeypatch):
    monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
    ledger_dir = tmp_path / "ledger"
    make_engine(ledger_dir)

    key_path = ledger_dir / ".ledger-auth.key"
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600


def test_cluster_hmac_key_is_shared_between_nodes(tmp_path, monkeypatch):
    shared_key = "ab" * 32
    monkeypatch.setenv("SHADOW313_LEDGER_HMAC_KEY", shared_key)
    first = make_engine(tmp_path / "node-a")
    second = make_engine(tmp_path / "node-b")

    entry = first.append("security.event", {"kind": "cluster-test"})
    verification = second.verify_entry_authentication(entry)

    assert verification["verified"] is True
    assert verification["authentication_scope"] == "cluster_shared"
    assert shared_key not in str(second.stats())


def test_invalid_cluster_key_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("SHADOW313_LEDGER_HMAC_KEY", "too-short")

    with pytest.raises(RuntimeError, match="64-character hex"):
        make_engine(tmp_path / "ledger")


def test_signing_failure_rolls_back_sequence_and_vector_clock(tmp_path, monkeypatch):
    monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
    engine = make_engine(tmp_path / "ledger")
    initial_clock = engine._vclock.snapshot()

    def fail_hmac(*_args, **_kwargs):
        raise RuntimeError("test signer failure")

    monkeypatch.setattr("shadow313.v4.ledger.ledger_engine.hmac.new", fail_hmac)

    with pytest.raises(RuntimeError, match="Entry signing failed"):
        engine.append("security.event", {"kind": "must-not-commit"})

    assert engine._sequence == 0
    assert engine._vclock.snapshot() == initial_clock
    assert engine.stats()["total_entries"] == 0
    assert engine.stats()["total_writes"] == 0


def test_tampered_entry_fails_authentication(tmp_path, monkeypatch):
    monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
    engine = make_engine(tmp_path / "ledger")
    entry = engine.append("security.event", {"kind": "original"})
    entry.payload_hash = "0" * 64

    result = engine.verify_entry_authentication(entry)

    assert result["verified"] is False
    assert result["status"] == "failed"


def test_legacy_unsigned_entry_is_not_reported_as_authenticated(tmp_path):
    engine = make_engine(tmp_path / "ledger")
    entry = LedgerEntry(
        entry_id="legacy-1",
        sequence=1,
        epoch=1,
        key="legacy",
        payload={"value": 1},
        payload_hash="legacy-hash",
        vector_clock={"ledger-node": 1},
        node_id="ledger-node",
        timestamp_ms=1,
    )

    result = engine.verify_entry_authentication(entry)

    assert result["verified"] is None
    assert result["status"] == "unsupported"


def test_production_cluster_requires_explicit_shared_key(tmp_path, monkeypatch):
    monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
    monkeypatch.setenv("SHADOW313_ENV", "production")

    with pytest.raises(RuntimeError, match="requires SHADOW313_LEDGER_HMAC_KEY"):
        make_engine(tmp_path / "production-ledger")


# ── Combined #242 + #255 behaviour ───────────────────────────────────────────

def test_resync_across_nodes_with_shared_cluster_key(tmp_path, monkeypatch):
    """Persistent shared key: a peer's SIGNED entries verify and import
    via resync (the ephemeral-proxy limitation of #255 is gone)."""
    monkeypatch.setenv("SHADOW313_LEDGER_HMAC_KEY", "cd" * 32)
    node_a = make_engine(tmp_path / "node-a")
    node_b = LedgerSyncEngine(
        node_id="peer-1", peer_nodes=["ledger-node", "peer-2"],
        ledger_dir=str(tmp_path / "node-b"), signing_mode="hmac")
    entry = node_a.append("security.event", {"kind": "cluster"})

    result = node_b.resync(from_epoch=1, source_entries=[entry.to_dict()])
    assert result["imported"] == 1
    assert result["rejected"] == 0


def test_resync_quarantines_entries_from_different_local_key(tmp_path, monkeypatch):
    """Local-only keys differ per node: foreign SIGNED claims that do
    not verify are quarantined by resync, never imported."""
    monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
    node_a = make_engine(tmp_path / "node-a")
    node_b = LedgerSyncEngine(
        node_id="peer-1", peer_nodes=["ledger-node", "peer-2"],
        ledger_dir=str(tmp_path / "node-b"), signing_mode="hmac")
    entry = node_a.append("security.event", {"kind": "local"})

    result = node_b.resync(from_epoch=1, source_entries=[entry.to_dict()])
    assert result["imported"] == 0
    assert result["rejected"] == 1


def test_invalid_cluster_key_fails_even_with_allow_unsigned(tmp_path, monkeypatch):
    """Misconfiguration is never papered over by dev-only unsigned mode."""
    monkeypatch.setenv("SHADOW313_LEDGER_HMAC_KEY", "zz" * 32)
    with pytest.raises(RuntimeError, match="64-character hex"):
        LedgerSyncEngine(
            node_id="ledger-node", peer_nodes=["peer-1"],
            ledger_dir=str(tmp_path / "ledger"), allow_unsigned=True,
            signing_mode="hmac")
