"""Crypto honesty regression tests (audit 2026-12-18, priority 1).

Proxy/simulated crypto must label itself as such, and encryption must
fail closed instead of silently downgrading to a repeating-key XOR.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
ENGINE_PATH = (
    REPO_ROOT
    / "ghost-watch-terminal/ghost_watch_terminal/src/core/engine.py"
)


def _load_engine():
    spec = importlib.util.spec_from_file_location("gw_engine", ENGINE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve via sys.modules
    spec.loader.exec_module(module)
    return module


class TestPQCLayerHonesty:
    def test_status_labels_simulated_pqc(self):
        layer = _load_engine().PQCLayer()
        status = layer.status()
        assert status["kem_simulated"] is True
        assert status["dsa_simulated"] is True
        assert status["real_pqc_signing"] is False
        assert status["real_key_establishment"] is False
        assert "SIMULATED" in status["kem"]
        assert "SIMULATED" in status["dsa"]
        # SLH label must never claim FIPS 205 compliance
        assert "FIPS 205" not in status["slh"] or "not FIPS 205" in status["slh"]

    def test_encrypt_fails_closed_without_cryptography(self):
        layer = _load_engine().PQCLayer()
        blocked = {
            "cryptography": None,
            "cryptography.hazmat": None,
            "cryptography.hazmat.primitives": None,
            "cryptography.hazmat.primitives.ciphers": None,
            "cryptography.hazmat.primitives.ciphers.aead": None,
        }
        with mock.patch.dict(sys.modules, blocked):
            with pytest.raises(RuntimeError, match="refusing to encrypt"):
                layer.encrypt(b"secret")

    def test_no_xor_fallback_in_source(self):
        source = ENGINE_PATH.read_text()
        assert "XOR fallback" not in source
        assert "key_stream" not in source

    def test_sign_does_not_silently_downgrade(self):
        layer = _load_engine().PQCLayer()

        class BrokenSigner:
            @staticmethod
            def sign(message, key):
                raise ValueError("boom")

        layer._pyspx = BrokenSigner
        layer._slh_sk = b"x" * 32
        with pytest.raises(ValueError, match="boom"):
            layer.sign(b"message")


class TestHardenedBindingHonesty:
    def test_key_infra_status_labels_proxy(self):
        from shadow313.v4.temporal_binding.hardened_binding import (
            HardenedKeyInfrastructure,
        )

        status = HardenedKeyInfrastructure().get_status()
        assert status["simulated"] is True
        assert status["real_pqc_signing"] is False
        assert "HMAC-SHA3-256 proxy" in status["parameter_set"]

    def test_trust_registry_status_labels_proxy(self):
        from shadow313.v4.temporal_binding.hardened_binding import (
            MLDSATrustRegistry,
        )

        reg = MLDSATrustRegistry(simulated=True)  # proxy labels under test
        reg.register_plugin("plugin-a", "key-a")
        status = reg.get_status()
        assert status["simulated"] is True
        assert status["hndl_protected"] is False
        result = reg.is_trusted("plugin-a", "key-a")
        assert result["trusted"] is True
        assert result["hndl_protected"] is False
        assert result["simulated"] is True


class TestSchnorrDemoEntropy:
    def test_secret_uses_secrets_module(self):
        source = (REPO_ROOT / "shadow313/tools/ai/nexus_tools.py").read_text()
        assert "secret = secrets.randbelow" in source
        assert "secret = random.randint" not in source
