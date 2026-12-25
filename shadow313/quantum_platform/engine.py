"""Deterministic QTE planner.

The first implementation intentionally supports a small, auditable intent set.
It does not generate arbitrary Python or Qiskit source from an LLM.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import AlgorithmPlan


class UnsupportedQuantumGoalError(ValueError):
    """Raised when a requested algorithm is not implemented and verified."""


@dataclass(frozen=True)
class AlgorithmDefinition:
    key: str
    name: str
    category: str
    status: str
    description: str


ALGORITHMS = {
    item.key: item
    for item in (
        AlgorithmDefinition(
            "shor",
            "Shor's factoring",
            "mathematics",
            "planned",
            "Period finding and order finding for integer factorization.",
        ),
        AlgorithmDefinition(
            "grover",
            "Grover search",
            "search",
            "planned",
            "Amplitude amplification for a defined oracle.",
        ),
        AlgorithmDefinition(
            "qrng",
            "Quantum random bit sampling",
            "cryptography",
            "implemented",
            (
                "Hadamard preparation and measurement; simulator output is not "
                "certified physical randomness."
            ),
        ),
        AlgorithmDefinition(
            "vqe",
            "Variational Quantum Eigensolver",
            "chemistry",
            "planned",
            "Hybrid variational energy estimation.",
        ),
        AlgorithmDefinition(
            "qaoa",
            "Quantum Approximate Optimization",
            "optimization",
            "planned",
            "Parameterized alternating operator ansatz.",
        ),
        AlgorithmDefinition(
            "bb84",
            "BB84 protocol model",
            "cryptography",
            "planned",
            "Educational protocol model; not a production QKD implementation.",
        ),
        AlgorithmDefinition(
            "vqc",
            "Variational quantum classifier",
            "machine-learning",
            "planned",
            "Parameterized quantum circuit classifier.",
        ),
        AlgorithmDefinition(
            "qpe",
            "Quantum Phase Estimation",
            "mathematics",
            "planned",
            "Eigenphase estimation for supported unitary operators.",
        ),
        AlgorithmDefinition(
            "quantum_walk",
            "Quantum walk search",
            "search",
            "planned",
            "Graph-based quantum walk search.",
        ),
        AlgorithmDefinition(
            "qsvm",
            "Quantum support vector kernel",
            "machine-learning",
            "planned",
            "Quantum feature-map kernel evaluation.",
        ),
        AlgorithmDefinition(
            "hhl",
            "HHL linear solver",
            "mathematics",
            "planned",
            "Quantum linear-system algorithm under stated sparsity and conditioning assumptions.",
        ),
        AlgorithmDefinition(
            "bernstein_vazirani",
            "Bernstein-Vazirani",
            "mathematics",
            "planned",
            "Hidden bit-string recovery with a phase oracle.",
        ),
        AlgorithmDefinition(
            "deutsch_jozsa",
            "Deutsch-Jozsa",
            "mathematics",
            "planned",
            "Promise-problem classification with an oracle.",
        ),
        AlgorithmDefinition(
            "simon",
            "Simon's algorithm",
            "mathematics",
            "planned",
            "Period finding for a two-to-one function.",
        ),
        AlgorithmDefinition(
            "qft",
            "Quantum Fourier Transform",
            "mathematics",
            "planned",
            "Fourier transform over computational basis states.",
        ),
        AlgorithmDefinition(
            "amplitude_estimation",
            "Amplitude estimation",
            "mathematics",
            "planned",
            "Amplitude estimation with a defined Grover operator.",
        ),
        AlgorithmDefinition(
            "teleportation",
            "Quantum teleportation",
            "communication",
            "planned",
            "State transfer using entanglement and classical communication.",
        ),
        AlgorithmDefinition(
            "superdense_coding",
            "Superdense coding",
            "communication",
            "planned",
            "Two classical bits encoded through shared entanglement.",
        ),
        AlgorithmDefinition(
            "bell_state",
            "Bell-state preparation",
            "foundations",
            "implemented",
            "Two-qubit entanglement preparation and correlation check.",
        ),
        AlgorithmDefinition(
            "qec",
            "Quantum error correction",
            "foundations",
            "planned",
            "Syndrome extraction and recovery for selected codes.",
        ),
        AlgorithmDefinition(
            "qml_kernel",
            "Quantum machine-learning kernel",
            "machine-learning",
            "planned",
            "Parameterized feature maps and kernel estimation.",
        ),
        AlgorithmDefinition(
            "chemistry_ansatz",
            "Quantum chemistry ansatz",
            "chemistry",
            "planned",
            "Hardware-efficient and chemistry-inspired ansatz families.",
        ),
        AlgorithmDefinition(
            "phase_kickback",
            "Phase kickback",
            "foundations",
            "planned",
            "Phase kickback demonstrations and oracle primitives.",
        ),
    )
}


class QuantumThoughtEngine:
    """Translate a bounded set of natural-language goals into typed plans."""

    _QRNG = re.compile(
        r"(?:generate|make|produce)?\s*(\d{1,4})\s*(?:quantum\s*)?(?:random\s*)?(?:bits?|qubits?)",
        re.I,
    )
    _FACTOR = re.compile(r"factor\s+(\d+)", re.I)

    def plan(self, goal: str) -> AlgorithmPlan:
        normalized = goal.strip()
        if not normalized:
            raise UnsupportedQuantumGoalError("A non-empty quantum goal is required.")

        qrng = self._QRNG.search(normalized)
        if qrng and ("random" in normalized.lower() or "qrng" in normalized.lower()):
            count = int(qrng.group(1))
            if not 1 <= count <= 256:
                raise UnsupportedQuantumGoalError(
                    "QRNG requests must contain between 1 and 256 bits."
                )
            return AlgorithmPlan(
                goal=normalized,
                algorithm="qrng",
                circuit_kind="qrng",
                parameters={"bits": count},
                explanation=(
                    "Prepare each qubit in an equal superposition and measure it. "
                    "Aer results are simulated and are not certified physical randomness."
                ),
            )

        if re.search(r"\bbell\b|entangl", normalized, re.I):
            return AlgorithmPlan(
                goal=normalized,
                algorithm="bell_state",
                circuit_kind="bell_state",
                parameters={"qubits": 2},
                explanation=(
                    "Prepare a Bell pair and verify correlated computational-basis measurements."
                ),
            )

        factor = self._FACTOR.search(normalized)
        if factor:
            number = int(factor.group(1))
            raise UnsupportedQuantumGoalError(
                f"Shor factoring for {number} is not implemented yet. "
                "No factorization result will be fabricated or inferred from a template."
            )

        raise UnsupportedQuantumGoalError(
            "No verified circuit template matches this goal. "
            "Currently implemented: Bell-state preparation and simulated QRNG."
        )
