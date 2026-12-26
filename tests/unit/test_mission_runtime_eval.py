"""End-to-end tests for MissionState persistence, deterministic replay, Ghost-Watch agent & Eval Suite."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from shadow313.core.mission_runtime import (
    DeterministicRNG,
    MissionSimulationRunner,
    ToolRegistry,
    register_default_toolkit_tools,
    run_baseline_evaluation_suite,
)


class MissionRuntimeEvaluationTests(unittest.TestCase):
    def test_baseline_4_scenario_evaluation_suite_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary = run_baseline_evaluation_suite(Path(tmp))
            self.assertEqual(summary["aggregate_metrics"]["scenarios_total"], 4)
            self.assertEqual(summary["aggregate_metrics"]["assertion_pass_rate"], 1.0)
            self.assertEqual(summary["aggregate_metrics"]["schema_validation_failures"], 1)
            self.assertEqual(summary["aggregate_metrics"]["budget_terminations"], 1)

    def test_resumable_mission_persistence_and_deterministic_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg = register_default_toolkit_tools(ToolRegistry())
            runner1 = MissionSimulationRunner(reg, Path(tmp))
            st = runner1.resume_or_create("msn-persist-01", 42079, "Sector 4 relay check", ["ping", "dns_check"])
            st, _ = runner1.step(st, "telemetry.ping_node", {"node_id": "relay-04"})
            self.assertEqual(st.status, "active")
            self.assertEqual(st.tick, 1)

            # Simulate container restart with a brand-new runner instance
            runner2 = MissionSimulationRunner(reg, Path(tmp))
            resumed = runner2.resume_or_create("msn-persist-01", 99999, "ignored on resume", ["ignored"])
            self.assertEqual(resumed.tick, 1)
            self.assertEqual(resumed.rng_seed, 42079)
            resumed, _ = runner2.step(resumed, "ci.layer12_dns_entropy", {"fqdn": "www.shadow313.dev"})
            self.assertEqual(resumed.status, "completed")
            self.assertEqual(len(resumed.envelopes), 2)
            self.assertGreater(resumed.envelopes[1].timestamp_ns, resumed.envelopes[0].timestamp_ns)

            # Deterministic trace replay reproduces identical outputs & terminal status
            replayed = runner2.replay_from_trace("msn-persist-01", "msn-replay-01", ["ping", "dns_check"])
            self.assertEqual(replayed.status, resumed.status)
            self.assertEqual([r.output for r in replayed.tool_results], [r.output for r in resumed.tool_results])

    def test_deterministic_rng_is_reproducible_and_half_open(self) -> None:
        first = DeterministicRNG(313)
        second = DeterministicRNG(313)
        values = [first.random() for _ in range(512)]
        self.assertEqual(values, [second.random() for _ in range(512)])
        self.assertTrue(all(0.0 <= value < 1.0 for value in values))

