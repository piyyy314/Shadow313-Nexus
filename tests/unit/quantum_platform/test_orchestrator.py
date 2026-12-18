"""Coverage for explicit quantum orchestration and capability validation."""

import builtins
from types import SimpleNamespace

import pytest

from shadow313.quantum_platform import orchestrator as orchestrator_module
from shadow313.quantum_platform.backend import AerSimulatorBackend
from shadow313.quantum_platform.models import AlgorithmPlan, ExecutionResult
from shadow313.quantum_platform.orchestrator import QuantumOrchestrator
from shadow313.quantum_platform.service import QuantumService


class _FakeBackend:
    name = "fake-local"
    execution_mode = "simulator"

    def execute(self, circuit, *, shots: int) -> ExecutionResult:
        return ExecutionResult(
            backend=self.name,
            execution_mode=self.execution_mode,
            shots=shots,
            counts={"00": shots // 2, "11": shots // 2},
            job_id="fake-job",
            metadata={"hardware_execution": False},
        )


def _plan() -> AlgorithmPlan:
    return AlgorithmPlan(
        goal="prepare a Bell state",
        algorithm="bell_state",
        circuit_kind="bell",
    )


def test_orchestrator_executes_only_the_selected_backend_and_lists_capabilities(monkeypatch):
    plan = _plan()
    monkeypatch.setattr(orchestrator_module, "build_circuit", lambda selected: selected)
    verified = []
    monkeypatch.setattr(
        orchestrator_module,
        "verify_result",
        lambda selected, result: verified.append((selected, result)),
    )
    orchestrator = QuantumOrchestrator(backends={"fake": _FakeBackend()})

    backends = orchestrator.available_backends()
    assert {item["name"] for item in backends} == {"aer", "fake"}
    assert next(item for item in backends if item["name"] == "fake") == {
        "name": "fake",
        "backend": "fake-local",
        "execution_mode": "simulator",
    }

    result = orchestrator.execute(plan, backend="fake", shots=128)
    assert result.backend == "fake-local"
    assert result.shots == 128
    assert verified == [(plan, result)]


def test_orchestrator_rejects_unconfigured_backend():
    orchestrator = QuantumOrchestrator(backends={"fake": _FakeBackend()})
    with pytest.raises(ValueError, match="not configured"):
        orchestrator.execute(_plan(), backend="cloud")


def test_orchestrator_run_goal_uses_the_deterministic_planner(monkeypatch):
    plan = _plan()
    result = ExecutionResult(
        backend="fake-local",
        execution_mode="simulator",
        shots=16,
        counts={"00": 8, "11": 8},
        job_id="planned-job",
        metadata={"hardware_execution": False},
    )

    class _Planner:
        def plan(self, goal: str) -> AlgorithmPlan:
            assert goal == "prepare a Bell state"
            return plan

    orchestrator = QuantumOrchestrator(backends={"fake": _FakeBackend()})
    monkeypatch.setattr(orchestrator_module, "QuantumThoughtEngine", _Planner)
    monkeypatch.setattr(
        orchestrator,
        "execute",
        lambda selected, *, backend, shots: result,
    )
    assert orchestrator.run_goal("prepare a Bell state", backend="fake", shots=16) == (
        plan,
        result,
    )


def test_aer_backend_rejects_invalid_shot_count_before_importing_qiskit():
    with pytest.raises(ValueError, match="between 1 and 100000"):
        AerSimulatorBackend().execute(object(), shots=0)


def test_aer_backend_fails_closed_when_optional_runtime_is_missing(monkeypatch):
    original_import = builtins.__import__

    def fail_quantum_import(name, *args, **kwargs):
        if name in {"qiskit", "qiskit_aer"}:
            raise ImportError("simulator runtime unavailable")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_quantum_import)
    with pytest.raises(RuntimeError, match="install the 'quantum' extra"):
        AerSimulatorBackend().execute(object(), shots=16)


def test_service_rejects_non_boolean_hardware_capability_flag():
    plan = _plan()
    result = ExecutionResult(
        backend="fake-local",
        execution_mode="simulator",
        shots=16,
        counts={"00": 8, "11": 8},
        job_id="invalid-capability",
        metadata={"hardware_execution": "yes"},
    )

    class _Engine:
        def plan(self, goal: str) -> AlgorithmPlan:
            return plan

    class _Orchestrator:
        def execute(self, selected, *, backend: str, shots: int, verify: bool):
            return result

    class _Binder:
        def create(self, payload):
            return SimpleNamespace(to_dict=lambda: {"payload": payload})

    service = QuantumService(
        engine=_Engine(),
        orchestrator=_Orchestrator(),
        binder=_Binder(),
    )
    with pytest.raises(RuntimeError, match="invalid hardware_execution"):
        service.execute("prepare a Bell state")
