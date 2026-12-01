"""Golden invariant tests independent of Qiskit installation."""

import pytest

from shadow313.quantum_platform.engine import QuantumThoughtEngine
from shadow313.quantum_platform.models import ExecutionResult
from shadow313.quantum_platform.verification import (
    QuantumVerificationError,
    verify_result,
)


def test_bell_state_invariant_accepts_correlated_counts():
    plan = QuantumThoughtEngine().plan("prepare a Bell pair")
    result = ExecutionResult(
        "qiskit-aer", "simulator", 100, {"00": 52, "11": 48}, "job-1"
    )
    verify_result(plan, result)


def test_bell_state_invariant_rejects_uncorrelated_counts():
    plan = QuantumThoughtEngine().plan("prepare a Bell pair")
    result = ExecutionResult(
        "qiskit-aer", "simulator", 100, {"00": 50, "01": 50}, "job-2"
    )
    with pytest.raises(QuantumVerificationError, match="correlation invariant"):
        verify_result(plan, result)


def test_result_counts_must_match_shot_count():
    plan = QuantumThoughtEngine().plan("prepare a Bell pair")
    result = ExecutionResult("qiskit-aer", "simulator", 100, {"00": 50}, "job-3")
    with pytest.raises(QuantumVerificationError, match="do not sum"):
        verify_result(plan, result)


def test_simulator_rejects_boolean_hardware_execution_flag():
    plan = QuantumThoughtEngine().plan("prepare a Bell pair")
    result = ExecutionResult(
        "qiskit-aer", "simulator", 100, {"00": 50, "11": 50}, "job-4",
        metadata={"hardware_execution": True},
    )
    with pytest.raises(QuantumVerificationError, match="marked as hardware"):
        verify_result(plan, result)


def test_simulator_accepts_false_hardware_execution_flag():
    plan = QuantumThoughtEngine().plan("prepare a Bell pair")
    result = ExecutionResult(
        "qiskit-aer", "simulator", 100, {"00": 50, "11": 50}, "job-5",
        metadata={"hardware_execution": False},
    )
    verify_result(plan, result)


def test_simulator_metadata_must_be_a_boolean_not_a_string():
    plan = QuantumThoughtEngine().plan("prepare a Bell pair")
    result = ExecutionResult(
        "qiskit-aer",
        "simulator",
        100,
        {"00": 50, "11": 50},
        "job-6",
        metadata={"simulator": "true"},
    )
    with pytest.raises(
        QuantumVerificationError, match="simulator metadata must be a boolean"
    ):
        verify_result(plan, result)
