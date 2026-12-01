"""Application service coordinating QTE, local execution and provenance."""

from __future__ import annotations

from typing import Any

from .binding import TemporalBinder
from .engine import QuantumThoughtEngine
from .ipfs import LocalIPFSClient
from .orchestrator import QuantumOrchestrator


class QuantumService:
    def __init__(
        self,
        *,
        engine: QuantumThoughtEngine | None = None,
        orchestrator: QuantumOrchestrator | None = None,
        binder: TemporalBinder | None = None,
        ipfs: LocalIPFSClient | None = None,
    ) -> None:
        self.engine = engine or QuantumThoughtEngine()
        self.orchestrator = orchestrator or QuantumOrchestrator()
        self.binder = binder or TemporalBinder()
        self.ipfs = ipfs

    def execute(self, goal: str, *, backend: str = "aer", shots: int = 1024) -> dict[str, Any]:
        plan = self.engine.plan(goal)
        result = self.orchestrator.execute(plan, backend=backend, shots=shots, verify=True)
        binding_payload = {
            "goal": plan.goal,
            "algorithm": plan.algorithm,
            "backend": result.backend,
            "execution_mode": result.execution_mode,
            "shots": result.shots,
            "counts": result.counts,
            "job_id": result.job_id,
            "metadata": result.metadata,
        }
        binding = self.binder.create(binding_payload).to_dict()
        ipfs_cid = self.ipfs.add_json(binding) if self.ipfs else None
        return {
            "plan": {
                "algorithm": plan.algorithm,
                "circuit_kind": plan.circuit_kind,
                "parameters": plan.parameters,
                "explanation": plan.explanation,
                "implementation_status": plan.implementation_status,
            },
            "execution": {
                "backend": result.backend,
                "execution_mode": result.execution_mode,
                "hardware_execution": False,
                "shots": result.shots,
                "counts": result.counts,
                "job_id": result.job_id,
            },
            "binding": binding,
            "ipfs_cid": ipfs_cid,
            "ipfs_anchored": ipfs_cid is not None,
        }
