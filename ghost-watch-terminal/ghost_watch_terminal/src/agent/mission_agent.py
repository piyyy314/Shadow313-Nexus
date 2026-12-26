"""Resumable Ghost-Watch Canary & Deception Mission Agent backed by MissionSimulationRunner."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from shadow313.core.mission_runtime import (
    MissionBudget,
    MissionSimulationRunner,
    MissionState,
    ToolContract,
    ToolRegistry,
    register_default_toolkit_tools,
)


class GhostWatchMissionAgent:
    """Runs persistent canary/deception ticks without resetting active mission simulations."""

    def __init__(self, state_dir: str | Path) -> None:
        self.registry = register_default_toolkit_tools(ToolRegistry())
        self.registry.register(
            ToolContract(
                name="deception.deploy_canary",
                handler=lambda inp, rng: {
                    "canary_id": f"cnr-{inp['host']}-{rng.randint(1000, 9999)}",
                    "armed": True,
                },
                required_inputs={"host": str},
                required_outputs={"canary_id": str, "armed": bool},
                capabilities=("deception", "ghost_watch"),
                side_effect="state_write",
                fallback_output={"canary_id": "cnr-fallback", "armed": False},
            )
        )
        self.runner = MissionSimulationRunner(self.registry, Path(state_dir))

    def run_canary_tick(self, mission_id: str, target_host: str, seed: int = 31301) -> tuple[MissionState, dict[str, Any]]:
        state = self.runner.resume_or_create(
            mission_id=mission_id,
            rng_seed=seed,
            objective=f"Maintain active canary watch on {target_host}",
            tasks=[f"arm:{target_host}", f"ping:{target_host}"],
            budget=MissionBudget(max_ticks=50, max_tool_calls=100, timeout_ms=30_000),
        )
        return self.runner.step(state, "deception.deploy_canary", {"host": target_host}, provenance="SIMULATION")
