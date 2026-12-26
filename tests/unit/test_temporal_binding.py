"""Unit tests — shadow313.v4.temporal_binding v4"""
import hashlib
import hmac
import json
import time

import pytest
from shadow313.v4.temporal_binding import temporal_binding as tb
from shadow313.v4.temporal_binding.temporal_binding import (
    _wait_for_313,
    _sha3_512,
    TemporalBindingEngine,
    Bind313Receipt,
)


def _shannon_entropy_check(s: str) -> float:
    """Helper for tests — compute Shannon entropy."""
    import math
    from collections import Counter
    if not s:
        return 0.0
    freq = Counter(s)
    n = len(s)
    return -sum((c/n) * math.log2(c/n) for c in freq.values())


class TestWaitFor313:
    def test_normalizes_coarse_clock_to_313_format(self, monkeypatch):
        monkeypatch.setattr(tb, "_now_ns", lambda: 1_700_000_000_123_456_700)
        assert _wait_for_313(max_wait_ms=0) == 1_700_000_000_123_456_313

    def test_returns_integer(self, monkeypatch):
        now = time.time_ns()
        timestamp = now - (now % 1000) + 313
        monkeypatch.setattr(tb, "_now_ns", lambda: timestamp)
        assert isinstance(_wait_for_313(max_wait_ms=100), int)

    def test_timestamp_is_recent(self, monkeypatch):
        now = time.time_ns()
        timestamp = now - (now % 1000) + 313
        monkeypatch.setattr(tb, "_now_ns", lambda: timestamp)
        observed = _wait_for_313(max_wait_ms=100)
        assert abs(time.time_ns() - observed) < 10_000_000

    def test_normalization_preserves_clock_bucket_and_sets_format_marker(self, monkeypatch):
        sampled = 1_700_000_000_123_456_789
        monkeypatch.setattr(tb, "_now_ns", lambda: sampled)

        normalized = _wait_for_313(max_wait_ms=0)

        assert normalized // 1000 == sampled // 1000
        assert normalized % 1000 == 313

    def test_rejects_negative_wait_compatibility_argument(self):
        with pytest.raises(ValueError, match="max_wait_ms must be non-negative"):
            _wait_for_313(max_wait_ms=-1)

class TestSHA3512:
    def test_returns_hex_string(self):
        result = _sha3_512(b"hello world")
        assert isinstance(result, str)
        assert len(result) == 128  # SHA3-512 = 64 bytes = 128 hex chars

    def test_deterministic(self):
        r1 = _sha3_512(b"test data")
        r2 = _sha3_512(b"test data")
        assert r1 == r2

    def test_different_inputs_different_hashes(self):
        r1 = _sha3_512(b"input1")
        r2 = _sha3_512(b"input2")
        assert r1 != r2

    def test_empty_input(self):
        result = _sha3_512(b"")
        assert len(result) == 128


class TestTemporalBindingEngine:
    def test_bind_creates_receipt(self, tmp_path):
        engine = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipt = engine.bind({"test": "data"}, session_id="test-session", module="test")
        assert isinstance(receipt, Bind313Receipt)
        assert receipt.timestamp % 1000 == 313
        assert receipt.receipt_id.startswith("313-v4-")

    def test_bind_increments_counter(self, tmp_path):
        engine = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        r1 = engine.bind({"a": 1})
        r2 = engine.bind({"b": 2})
        assert r2.bind_index == r1.bind_index + 1

    def test_bind_saves_receipt_file(self, tmp_path):
        engine = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipt = engine.bind({"test": True})
        receipt_file = tmp_path / f"{receipt.receipt_id}.json"
        assert receipt_file.exists()

    def test_verify_valid_receipt(self, tmp_path, monkeypatch):
        key = b"temporal-binding-test-key"
        monkeypatch.setenv("SHADOW313_BIND_KEY", key.decode())

        def test_signer(message):
            signature = hmac.new(key, message, hashlib.sha256).hexdigest()
            return signature, "HMAC-SHA256 (shared-secret)", ""

        monkeypatch.setattr(tb, "_sign_slh_dsa", test_signer)
        engine = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipt = engine.bind({"verify": "me"})
        result = engine.verify(receipt.receipt_id)

        assert result["valid"] is True
        assert result["checks"]["timestamp_ends_313"] is True
        assert result["checks"]["sha3_512_matches"] is True
        assert result["checks"]["signature_verified"] is True
        assert result["checks"]["ipfs_anchor_recorded"] is False

    def test_verify_rejects_tampered_receipt(self, tmp_path, monkeypatch):
        key = b"temporal-binding-test-key"
        monkeypatch.setenv("SHADOW313_BIND_KEY", key.decode())

        def test_signer(message):
            return hmac.new(key, message, hashlib.sha256).hexdigest(), "HMAC-SHA256 (shared-secret)", ""

        monkeypatch.setattr(tb, "_sign_slh_dsa", test_signer)
        engine = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipt = engine.bind({"verify": "me"})
        receipt_file = tmp_path / f"{receipt.receipt_id}.json"
        data = json.loads(receipt_file.read_text())
        data["content_hash"] = "0" * 64
        receipt_file.write_text(json.dumps(data))

        result = engine.verify(receipt.receipt_id)
        assert result["valid"] is False
        assert result["checks"]["sha3_512_matches"] is False
        assert result["checks"]["signature_verified"] is False

    def test_unsigned_receipt_is_not_valid(self, tmp_path):
        engine = TemporalBindingEngine(
            receipts_dir=tmp_path,
            ipfs_enabled=False,
            signing_enabled=False,
        )
        receipt = engine.bind({"unsigned": True})
        result = engine.verify(receipt.receipt_id)
        assert result["valid"] is False
        assert result["checks"]["signature_verified"] is False
        assert receipt.algorithm.startswith("UNSIGNED")

    def test_verify_nonexistent_receipt(self, tmp_path):
        engine = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        result = engine.verify("313-v4-99999999")
        assert result["valid"] is False
        assert "error" in result

    def test_list_receipts(self, tmp_path):
        engine = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        engine.bind({"a": 1})
        engine.bind({"b": 2})
        receipts = engine.list_receipts()
        assert len(receipts) == 2

    def test_receipt_to_dict(self, tmp_path):
        engine  = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipt = engine.bind({"data": "test"})
        d = receipt.to_dict()
        assert "receipt_id"   in d
        assert "timestamp"    in d
        assert "sha3_512"     in d
        assert "algorithm"    in d
        assert "ipfs_cid"     in d
        assert "timestamp_iso" in d
        assert d["schema_version"] == 2
        assert "public_key" in d

    def test_receipt_id_format(self, tmp_path):
        engine  = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipt = engine.bind({})
        assert receipt.receipt_id.startswith("313-v4-")
        # Should be zero-padded 8 digits
        parts = receipt.receipt_id.split("-")
        assert len(parts[2]) == 8

    def test_bind_string_content(self, tmp_path):
        engine  = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipt = engine.bind("plain string content")
        assert receipt.timestamp % 1000 == 313

    def test_ipfs_disabled_uses_local_hash(self, tmp_path):
        engine  = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipt = engine.bind({"test": True})
        # When IPFS is disabled, should use local hash fallback
        assert receipt.ipfs_cid == "disabled" or receipt.ipfs_cid.startswith("local:")

    def test_sha3_512_in_receipt(self, tmp_path):
        engine  = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipt = engine.bind({"content": "test"})
        assert len(receipt.sha3_512) == 128  # SHA3-512 hex = 128 chars

    def test_multiple_binds_unique_receipts(self, tmp_path):
        engine = TemporalBindingEngine(receipts_dir=tmp_path, ipfs_enabled=False)
        receipts = [engine.bind({"i": i}) for i in range(5)]
        ids = [r.receipt_id for r in receipts]
        assert len(set(ids)) == 5  # all unique