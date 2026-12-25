"""Explicit backend orchestration with no implicit cloud fallback."""

from __future__ import annotations

from .backend import AerSimulatorBackend, QuantumBackend
from .circuits import build_circuit
from .engine import QuantumThoughtEngine
from .models import AlgorithmPlan, ExecutionResult
from .verification import verify_result


class QuantumOrchestrator:
    def __init__(self, backends: dict[str, QuantumBackend] | None = None) -> None:
        self._backends: dict[str, QuantumBackend] = {"aer": AerSimulatorBackend()}
        if backends:
            self._backends.update(backends)

    def available_backends(self) -> list[dict[str, str]]:
        return [
            {
                "name": key,
                "backend": backend.name,
                "execution_mode": backend.execution_mode,
            }
            for key, backend in sorted(self._backends.items())
        ]

    def execute(
        self,
        plan: AlgorithmPlan,
        *,
        backend: str = "aer",
        shots: int = 1024,
        verify: bool = True,
    ) -> ExecutionResult:
        selected = self._backends.get(backend)
        if selected is None:
            raise ValueError(
                f"Backend {backend!r} is not configured. "
                "Cloud backends require an explicit, separately validated adapter."
            )
        circuit = build_circuit(plan)
        result = selected.execute(circuit, shots=shots)
        if verify:
            verify_result(plan, result)
        return result

    def run_goal(
        self,
        goal: str,
        *,
        backend: str = "aer",
        shots: int = 1024,
    ) -> tuple[AlgorithmPlan, ExecutionResult]:
        plan = QuantumThoughtEngine().plan(goal)
        return plan, self.execute(plan, backend=backend, shots=shots)
