"""QRNG statistical sanity checks; these are not entropy certification tests."""

import pytest

from shadow313.quantum_platform.engine import QuantumThoughtEngine
from shadow313.quantum_platform.models import ExecutionResult
from shadow313.quantum_platform.verification import (
    QuantumVerificationError,
    verify_result,
)


def _plan():
    return QuantumThoughtEngine().plan("generate 8 quantum random bits")


def test_qrng_accepts_uniform_synthetic_distribution():
    counts = {format(value, "08b"): 1 for value in range(256)}
    verify_result(
        _plan(),
        ExecutionResult("test", "simulator", 256, counts, "uniform"),
    )


def test_qrng_rejects_gross_single_bit_bias():
    with pytest.raises(QuantumVerificationError, match="monobit bias"):
        verify_result(
            _plan(),
            ExecutionResult("test", "simulator", 128, {"00000000": 128}, "biased"),
        )


def test_qrng_rejects_pairwise_correlated_bits_even_when_each_bit_is_balanced():
    with pytest.raises(QuantumVerificationError, match="pairwise correlation"):
        verify_result(
            _plan(),
            ExecutionResult(
                "test",
                "simulator",
                128,
                {"00000000": 64, "11111111": 64},
                "correlated",
            ),
        )


def test_qrng_requires_minimum_sample_size():
    with pytest.raises(QuantumVerificationError, match="at least 128"):
        verify_result(
            _plan(),
            ExecutionResult(
                "test",
                "simulator",
                64,
                {"00000000": 32, "11111111": 32},
                "small",
            ),
        )
