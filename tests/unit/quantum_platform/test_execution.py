"""Execute real Qiskit Aer circuits and validate known invariants."""

import pytest

from shadow313.quantum_platform.engine import QuantumThoughtEngine
from shadow313.quantum_platform.orchestrator import QuantumOrchestrator


def test_bell_state_executes_on_local_aer_and_passes_verifier():
    pytest.importorskip("qiskit")
    pytest.importorskip("qiskit_aer")
    plan = QuantumThoughtEngine().plan("prepare an entangled Bell pair")
    result = QuantumOrchestrator().execute(plan, shots=512)

    assert result.backend == "qiskit-aer"
    assert result.execution_mode == "simulator"
    assert result.metadata["hardware_execution"] is False
    assert sum(result.counts.values()) == 512
    assert set(result.counts).issubset({"00", "11"})


def test_qrng_circuit_returns_requested_width_without_claiming_true_entropy():
    pytest.importorskip("qiskit")
    pytest.importorskip("qiskit_aer")
    plan = QuantumThoughtEngine().plan("generate 8 quantum random bits")
    result = QuantumOrchestrator().execute(plan, shots=256)

    assert sum(result.counts.values()) == 256
    assert all(len(bitstring.replace(" ", "")) == 8 for bitstring in result.counts)
    assert result.metadata["simulator"] is True
