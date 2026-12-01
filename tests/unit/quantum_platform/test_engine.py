"""Tests for the deterministic Quantum Thought Engine planner."""

import pytest

from shadow313.quantum_platform.engine import (
    ALGORITHMS,
    QuantumThoughtEngine,
    UnsupportedQuantumGoalError,
)


def test_algorithm_catalog_contains_23_entries():
    assert len(ALGORITHMS) == 23
    assert ALGORITHMS["shor"].status == "planned"
    assert ALGORITHMS["qrng"].status == "implemented"


def test_qrng_goal_is_bounded_and_explainable():
    plan = QuantumThoughtEngine().plan("generate 256 quantum random bits")
    assert plan.algorithm == "qrng"
    assert plan.parameters == {"bits": 256}
    assert "not certified physical randomness" in plan.explanation


def test_bell_state_goal_selects_supported_circuit():
    plan = QuantumThoughtEngine().plan("prepare an entangled Bell pair")
    assert plan.algorithm == "bell_state"
    assert plan.circuit_kind == "bell_state"


def test_shor_request_fails_closed_instead_of_fabricating_a_result():
    with pytest.raises(UnsupportedQuantumGoalError, match="not implemented yet"):
        QuantumThoughtEngine().plan("factor 21")


def test_qrng_limits_are_enforced():
    with pytest.raises(UnsupportedQuantumGoalError, match="between 1 and 256"):
        QuantumThoughtEngine().plan("generate 1024 quantum random bits")
