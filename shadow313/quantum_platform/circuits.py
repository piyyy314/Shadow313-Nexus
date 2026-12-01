"""Safe, typed Qiskit circuit builders; no dynamic code execution."""

from __future__ import annotations

from .models import AlgorithmPlan


def build_circuit(plan: AlgorithmPlan):
    """Build a circuit from an approved plan using optional Qiskit dependencies."""
    try:
        from qiskit import QuantumCircuit
    except ImportError as exc:
        raise RuntimeError(
            "Quantum circuit execution requires the 'quantum' extra: "
            "pip install 'shadow313-nexus[quantum]'"
        ) from exc

    if plan.circuit_kind == "bell_state":
        circuit = QuantumCircuit(2, 2, name="shadow313_bell_state")
        circuit.h(0)
        circuit.cx(0, 1)
        circuit.measure([0, 1], [0, 1])
        return circuit

    if plan.circuit_kind == "qrng":
        bits = int(plan.parameters["bits"])
        circuit = QuantumCircuit(bits, bits, name="shadow313_qrng")
        circuit.h(range(bits))
        circuit.measure(range(bits), range(bits))
        return circuit

    raise ValueError(f"Unsupported circuit kind: {plan.circuit_kind}")
