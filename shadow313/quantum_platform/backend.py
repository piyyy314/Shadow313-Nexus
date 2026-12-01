"""Backend protocol and local Qiskit Aer implementation."""

from __future__ import annotations

import uuid
from typing import Protocol

from .models import ExecutionResult


class QuantumBackend(Protocol):
    name: str
    execution_mode: str

    def execute(self, circuit, *, shots: int) -> ExecutionResult: ...


class AerSimulatorBackend:
    """Explicit local simulator backend; it never silently routes to cloud hardware."""

    name = "qiskit-aer"
    execution_mode = "simulator"

    def execute(self, circuit, *, shots: int) -> ExecutionResult:
        if not 1 <= shots <= 100_000:
            raise ValueError("shots must be between 1 and 100000")
        try:
            from qiskit import transpile
            from qiskit_aer import AerSimulator
        except ImportError as exc:
            raise RuntimeError(
                "Local execution requires qiskit and qiskit-aer; install the 'quantum' extra."
            ) from exc

        simulator = AerSimulator()
        compiled = transpile(circuit, simulator)
        job = simulator.run(compiled, shots=shots)
        result = job.result()
        counts = {str(key): int(value) for key, value in result.get_counts().items()}
        return ExecutionResult(
            backend=self.name,
            execution_mode=self.execution_mode,
            shots=shots,
            counts=counts,
            job_id=str(job.job_id() if hasattr(job, "job_id") else uuid.uuid4()),
            metadata={"simulator": True, "hardware_execution": False},
        )
