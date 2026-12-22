"""DW-1: real ML-DSA-65 (FIPS 204) ledger + trust-registry signing.

Real-signature tests skip cleanly when pqcrypto (the 'quantum' extra)
is unavailable; fail-closed tests run regardless. No NIST ACVP/KAT
vectors are available through pqcrypto's API (keygen takes no seed,
signing is hedged), so correctness is checked by independent raw
pqcrypto verification plus FIPS 204 size assertions — KATs remain a
follow-up noted in the PR.
"""
from __future__ import annotations

import base64
import sys
import types

import pytest

from shadow313.v4.ledger.ledger_engine import (
    LedgerEntry,
    LedgerSigningError,
    LedgerSyncEngine,
)
from shadow313.v4.temporal_binding.hardened_binding import MLDSATrustRegistry

try:
    from pqcrypto.sign import ml_dsa_65 as pqcrypto
except ImportError:  # pragma: no cover - exercised only without the extra
    pqcrypto = None

# Real-signature tests need pqcrypto; fail-closed and simulated-label
# tests must run regardless, so the skip is per-class/test, never
# module-level.
requires_pqcrypto = pytest.mark.skipif(
    pqcrypto is None, reason="DW-1 real ML-DSA-65 needs pqcrypto"
)


def _signer():
    from shadow313.quantum_platform.binding import MLDSA65Signer

    return MLDSA65Signer()


def _ml_dsa_engine(tmp_path, node="node-a", signer=None, **kwargs):
    kwargs.setdefault("ml_dsa_signer", signer or _signer())
    return LedgerSyncEngine(
        node_id=node,
        peer_nodes=["node-b"],
        ledger_dir=str(tmp_path / node),
        **kwargs,
    )


@requires_pqcrypto
class TestLedgerMLDSA:
    def test_round_trip_labels_and_co_signature(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
        engine = _ml_dsa_engine(tmp_path)
        entry = engine.append("security.event", {"kind": "dw1"})

        assert entry.signature_algorithm == "ML-DSA-65"
        assert entry.signature_status == "SIGNED"
        assert entry.hmac_algorithm == "HMAC-SHA3-256"
        assert entry.hmac_signature
        # FIPS 204 ML-DSA-65 sizes.
        assert len(bytes.fromhex(entry.signature)) == 3309
        assert len(bytes.fromhex(entry.signer_public_key)) == 1952
        assert entry.signer_public_key == engine.ml_dsa_public_key_hex()

        verdict = engine.verify_entry(entry)
        assert verdict["verified"] is True
        assert verdict["hmac_verified"] is True

        auth = engine.verify_entry_authentication(entry)
        assert auth["verified"] is True
        assert auth["algorithm"] == "ML-DSA-65"
        assert auth["authentication_type"] == "public_key_signature"
        assert auth["real_pqc_signing"] is True

        summary = engine.stats()["signing"]
        assert summary["signing_mode"] == "ml-dsa-65"
        assert summary["real_pqc_signing"] is True

    def test_signature_verifies_with_raw_pqcrypto(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
        engine = _ml_dsa_engine(tmp_path)
        entry = engine.append("k", {"v": 1})
        # Independent path: raw library verify, no ledger code involved.
        pqcrypto.verify(
            bytes.fromhex(entry.signer_public_key),
            engine._sign_input(entry),
            bytes.fromhex(entry.signature),
        )

    def test_tampering_fails_verification(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
        engine = _ml_dsa_engine(tmp_path)
        entry = engine.append("k", {"v": 1})

        forged = LedgerEntry(**{**entry.__dict__, "payload_hash": "00" * 32})
        assert engine.verify_entry(forged)["verified"] is False

        raw = bytearray(bytes.fromhex(entry.signature))
        raw[0] ^= 1
        forged = LedgerEntry(**{**entry.__dict__, "signature": raw.hex()})
        assert engine.verify_entry(forged)["verified"] is False

    def test_cross_node_resync_requires_explicit_trust(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
        signer_a = _signer()
        node_a = _ml_dsa_engine(tmp_path, "node-a", signer_a)
        entry = node_a.append("k", {"v": 1})
        exported = entry.to_dict()
        exported["payload"] = {"v": 1}

        # No trusted key registered for node-a: rejected, no TOFU.
        node_b = _ml_dsa_engine(tmp_path, "node-b")
        result = node_b.resync(1, [exported])
        assert result["imported"] == 0
        assert result["rejected"] == 1
        assert "trusted" in result["rejections"][0]["reason"]

        # Explicit registry entry: imports and verifies.
        node_c = _ml_dsa_engine(
            tmp_path, "node-c",
            trusted_peer_keys={"node-a": signer_a.public_key.hex()},
        )
        result = node_c.resync(1, [exported])
        assert result["imported"] == 1
        assert node_c.verify_entry(node_c.get_entries_in_epoch(1)[0])["verified"]

    def test_wrong_trusted_key_and_key_substitution_rejected(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
        signer_a = _signer()
        node_a = _ml_dsa_engine(tmp_path, "node-a", signer_a)
        entry = node_a.append("k", {"v": 1})

        wrong = _ml_dsa_engine(
            tmp_path, "node-b",
            trusted_peer_keys={"node-a": _signer().public_key.hex()},
        )
        assert wrong.verify_entry(entry)["verified"] is False

        # Claimed signer key swapped for an attacker's: mismatch vs registry.
        substituted = LedgerEntry(**{
            **entry.__dict__,
            "signer_public_key": _signer().public_key.hex(),
        })
        trusting = _ml_dsa_engine(
            tmp_path, "node-c",
            trusted_peer_keys={"node-a": signer_a.public_key.hex()},
        )
        verdict = trusting.verify_entry(substituted)
        assert verdict["verified"] is False
        assert "does not match trusted key" in verdict["reason"]

    def test_legacy_hmac_entry_still_verifies(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
        legacy = LedgerSyncEngine(
            node_id="node-a", peer_nodes=[], ledger_dir=str(tmp_path / "shared"),
            signing_mode="hmac",
        )
        entry = legacy.append("k", {"v": "legacy"})
        assert entry.signature_algorithm == "HMAC-SHA3-256"

        upgraded = LedgerSyncEngine(
            node_id="node-a", peer_nodes=[], ledger_dir=str(tmp_path / "shared"),
            ml_dsa_signer=_signer(),
        )
        assert upgraded.verify_entry(entry)["verified"] is True
        auth = upgraded.verify_entry_authentication(entry)
        assert auth["authentication_type"] == "symmetric_shared_secret"
        assert auth["real_pqc_signing"] is False

    def test_persistent_keypair_wrapped_at_rest(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SHADOW313_LEDGER_HMAC_KEY", raising=False)
        pytest.importorskip("cryptography")
        keyring_module = pytest.importorskip("keyring")
        from keyring.backends import SecretService

        store: dict[str, str] = {}
        backend = object.__new__(SecretService.Keyring)
        monkeypatch.setattr(keyring_module, "get_keyring", lambda: backend)
        monkeypatch.setattr(
            keyring_module,
            "get_password",
            lambda service, name: store.get(f"{service}:{name}"),
        )
        monkeypatch.setattr(
            keyring_module,
            "set_password",
            lambda service, name, value: store.__setitem__(
                f"{service}:{name}", value
            ),
        )

        ledger_dir = tmp_path / "ledger"
        first = LedgerSyncEngine(
            node_id="node-a", peer_nodes=[], ledger_dir=str(ledger_dir))
        entry = first.append("k", {"v": 1})
        assert entry.signature_algorithm == "ML-DSA-65"

        key_file = ledger_dir / ".ledger-ml-dsa-65.json"
        assert key_file.exists()
        secret = first._ml_dsa_signer.secret_key
        file_text = key_file.read_text()
        assert secret.hex() not in file_text
        assert base64.b64encode(secret).decode() not in file_text

        second = LedgerSyncEngine(
            node_id="node-a", peer_nodes=[], ledger_dir=str(ledger_dir))
        assert second.ml_dsa_public_key_hex() == first.ml_dsa_public_key_hex()
        assert second.verify_entry(entry)["verified"] is True


class TestFailClosed:
    def test_unknown_signing_mode_rejected(self, tmp_path):
        with pytest.raises(LedgerSigningError, match="signing_mode"):
            LedgerSyncEngine(
                node_id="n", peer_nodes=[], ledger_dir=str(tmp_path),
                signing_mode="rsa",
            )

    def test_bad_trusted_peer_key_rejected(self, tmp_path):
        stub_signer = types.SimpleNamespace(
            public_key=b"x" * 1952, sign=lambda message: b"")
        with pytest.raises(LedgerSigningError, match="1952-byte"):
            _ml_dsa_engine(
                tmp_path, signer=stub_signer,
                trusted_peer_keys={"node-b": "abcd"})

    def test_signer_without_valid_public_key_rejected(self, tmp_path):
        class BadSigner:
            public_key = b"short"

            def sign(self, message):
                return b"x"

        with pytest.raises(LedgerSigningError, match="1952-byte"):
            _ml_dsa_engine(tmp_path, signer=BadSigner())

    def test_unavailable_ml_dsa_infrastructure_fails_closed(
        self, tmp_path, monkeypatch
    ):
        from shadow313.quantum_platform import binding

        def boom(**kwargs):
            raise RuntimeError("no keychain in test")

        monkeypatch.setattr(
            binding.MLDSA65Signer, "load_or_create", staticmethod(boom))
        with pytest.raises(LedgerSigningError, match="ML-DSA-65 signing unavailable"):
            LedgerSyncEngine(
                node_id="n", peer_nodes=[], ledger_dir=str(tmp_path / "l"))


class TestTrustRegistryMLDSA:
    @requires_pqcrypto
    def test_real_registry_round_trip_and_labels(self):
        reg = MLDSATrustRegistry(signer=_signer())
        reg.register_plugin("plugin-a", "key-a")

        result = reg.is_trusted("plugin-a", "key-a")
        assert result["trusted"] is True
        assert result["signature_algo"] == "ML-DSA-65"
        assert result["simulated"] is False
        assert result["real_pqc_signing"] is True
        assert result["hndl_protected"] is True

        status = reg.get_status()
        assert status["signature_algo"] == "ML-DSA-65"
        assert status["simulated"] is False
        assert status["integrity_ok"] is True
        assert len(bytes.fromhex(reg.public_key)) == 1952
        assert len(bytes.fromhex(reg._registry_signature)) == 3309

    @requires_pqcrypto
    def test_real_registry_tamper_detected(self):
        reg = MLDSATrustRegistry(signer=_signer())
        reg.register_plugin("plugin-a", "key-a")
        reg._registry["malicious-plugin"] = "evil-key"
        assert reg.verify_registry_integrity() is False
        assert reg.is_trusted("plugin-a", "key-a")["trusted"] is False

    def test_simulated_registry_labels_itself(self):
        reg = MLDSATrustRegistry(simulated=True)
        reg.register_plugin("plugin-a", "key-a")
        status = reg.get_status()
        assert status["simulated"] is True
        assert status["real_pqc_signing"] is False
        assert "proxy" in status["signature_algo"]

    def test_registry_unavailable_infrastructure_fails_closed(self, monkeypatch):
        from shadow313.quantum_platform import binding

        def boom(**kwargs):
            raise RuntimeError("no keychain in test")

        monkeypatch.setattr(
            binding.MLDSA65Signer, "load_or_create", staticmethod(boom))
        with pytest.raises(RuntimeError, match="refusing to fall back"):
            MLDSATrustRegistry()
