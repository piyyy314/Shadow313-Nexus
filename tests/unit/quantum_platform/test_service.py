"""Service consent and backend-truth regression tests."""

import pytest

from shadow313.quantum_platform.models import AlgorithmPlan, ExecutionResult
from shadow313.quantum_platform.service import QuantumService


class StubEngine:
    def plan(self, goal):
        return AlgorithmPlan(goal, "bell_state", "bell", explanation="test")


class StubOrchestrator:
    def execute(self, plan, *, backend, shots, verify):
        return ExecutionResult(
            backend="test-simulator",
            execution_mode="simulator",
            shots=shots,
            counts={"00": shots // 2, "11": shots - shots // 2},
            job_id="job-test",
            metadata={"hardware_execution": False, "simulator": True},
        )


class StubBindingRecord:
    def __init__(self, payload):
        self.payload = payload

    def to_dict(self):
        return {"payload": self.payload, "signature_algorithm": "test-only"}


class StubBinder:
    def create(self, payload):
        return StubBindingRecord(payload)


class StubIPFS:
    def __init__(self):
        self.calls = 0

    def add_json(self, value):
        self.calls += 1
        return "b" + "a" * 35


def test_ipfs_is_not_called_without_explicit_consent():
    ipfs = StubIPFS()
    service = QuantumService(
        engine=StubEngine(),
        orchestrator=StubOrchestrator(),
        binder=StubBinder(),
        ipfs=ipfs,
    )
    result = service.execute("prepare Bell pair")
    assert ipfs.calls == 0
    assert result["ipfs_cid"] is None
    assert result["ipfs_anchored"] is False


def test_ipfs_is_called_only_after_explicit_opt_in():
    ipfs = StubIPFS()
    service = QuantumService(
        engine=StubEngine(),
        orchestrator=StubOrchestrator(),
        binder=StubBinder(),
        ipfs=ipfs,
    )
    result = service.execute("prepare Bell pair", anchor_to_ipfs=True)
    assert ipfs.calls == 1
    assert result["ipfs_anchored"] is True


def test_ipfs_opt_in_fails_closed_when_no_client_is_configured():
    service = QuantumService(
        engine=StubEngine(),
        orchestrator=StubOrchestrator(),
        binder=StubBinder(),
    )
    with pytest.raises(RuntimeError, match="no local IPFS client"):
        service.execute("prepare Bell pair", anchor_to_ipfs=True)


def test_hardware_execution_flag_comes_from_backend_metadata():
    service = QuantumService(
        engine=StubEngine(),
        orchestrator=StubOrchestrator(),
        binder=StubBinder(),
    )
    result = service.execute("prepare Bell pair")
    assert result["execution"]["hardware_execution"] is False
