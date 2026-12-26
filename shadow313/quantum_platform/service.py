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

    def run(
        self,
        goal: str,
        *,
        backend: str = "aer",
        shots: int = 1024,
        anchor_to_ipfs: bool = False,
    ) -> dict[str, Any]:
        """Execute locally and anchor only after an explicit caller opt-in."""
        if anchor_to_ipfs and self.ipfs is None:
            raise RuntimeError(
                "IPFS anchoring was requested but no local IPFS client is configured."
            )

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
        ipfs_cid = self.ipfs.add_json(binding) if anchor_to_ipfs and self.ipfs is not None else None
        hardware_execution = result.metadata.get(
            "hardware_execution", result.execution_mode == "hardware"
        )
        if not isinstance(hardware_execution, bool):
            raise RuntimeError("Backend returned an invalid hardware_execution capability flag.")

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
                "hardware_execution": hardware_execution,
                "shots": result.shots,
                "counts": result.counts,
                "job_id": result.job_id,
            },
            "binding": binding,
            "ipfs_cid": ipfs_cid,
            "ipfs_anchored": ipfs_cid is not None,
        }

    # Backward-compatible alias for existing integrations.
    execute = run
