"""ML-DSA-65 and 313 Temporal Binding regression tests."""

import pytest

pytest.importorskip("pqcrypto")

from shadow313.quantum_platform.binding import MLDSA65Signer, TemporalBinder


def test_binding_round_trip_and_tamper_rejection():
    binder = TemporalBinder(max_wait_seconds=10)
    record = binder.create({"algorithm": "bell_state", "counts": {"00": 50, "11": 50}})
    payload = record.to_dict()

    assert payload["timestamp_ns"] % 1000 == 313
    assert payload["signature_algorithm"] == "ML-DSA-65"
    assert TemporalBinder.verify(payload) is True

    payload["payload"]["counts"]["00"] = 49
    assert TemporalBinder.verify(payload) is False


def test_mldsa_signature_is_not_hmac():
    signer = MLDSA65Signer()
    message = b"shadow313 quantum binding test"
    signature = signer.sign(message)

    assert signer.algorithm == "ML-DSA-65"
    assert signer.verify(message, signature)
    assert not signer.verify(message + b"!", signature)
