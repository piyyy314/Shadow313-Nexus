"""Typed MissionState, EvidenceEnvelopeV1, Modular ToolRegistry, Replay & Evaluation Harness."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from collections.abc import Callable
from typing import Any, Literal

from shadow313.ci.check_namespace_confusion import check_internal_prefix_on_pypi
from shadow313.ci.dns_monitor import analyze_dns_subdomain_entropy
from shadow313.ci.gist_monitor import analyze_pypi_release_metadata
from shadow313.ci.runtime_monitor import MonitorConfig, RuntimeMonitor
from shadow313.ci.scan_confusables import check_skeleton_collisions
from shadow313.ci.slsa_verifier import check_pep740_attestation
from shadow313.modules.defense.ssh_hardening import audit_ssh_algorithms
from shadow313.v4.intelligence.hybrid_rag_lora_router import HybridDecisionRouter

MissionStatus = Literal[
    "active",
    "paused",
    "completed",
    "completed_with_fallback",
    "aborted_budget",
    "aborted_operator",
]
SideEffectClass = Literal["read_only", "state_write", "external_network", "host_mutate"]
ProvenanceClass = Literal["CONFIRMED", "SIMULATION", "DEMO"]


class DeterministicRNG:
    """Reproducible hash-based random stream for simulations, never for secrets."""

    def __init__(self, seed: int) -> None:
        self._seed = str(seed).encode("utf-8")
        self._counter = 0

    def random(self) -> float:
        block = hashlib.sha256(
            self._seed + self._counter.to_bytes(8, "big")
        ).digest()
        self._counter += 1
        return (int.from_bytes(block[:8], "big") >> 11) / 2**53


class SchemaValidationError(ValueError):
    """Raised when a mission state or tool input/output violates its typed contract."""


@dataclass
class MissionBudget:
    max_ticks: int = 100
    max_tool_calls: int = 250
    used_tool_calls: int = 0
    timeout_ms: int = 60_000


@dataclass
class MissionInputs:
    objective: str
    constraints: dict[str, Any] = field(
        default_factory=lambda: {"allow_side_effects": True, "max_retries_per_step": 2}
    )


@dataclass
class WorkingMemory:
    active_phase: str = "init"
    open_tasks: list[str] = field(default_factory=list)
    pending_escalations: list[str] = field(default_factory=list)


@dataclass
class ToolCallOutcome:
    call_id: str
    tool_name: str
    tick: int
    ok: bool
    output: dict[str, Any]
    attempts: int = 1
    used_fallback: bool = False
    error: str | None = None


@dataclass
class ArtifactRef:
    artifact_id: str
    kind: str
    uri: str
    provenance_class: ProvenanceClass = "SIMULATION"


@dataclass
class TerminationInfo:
    reason: str | None = None
    completed_at: str | None = None


@dataclass
class EvidenceEnvelopeV1:
    envelope_id: str
    mission_id: str
    tick: int
    timestamp_ns: int
    provenance_class: ProvenanceClass
    source_component: str
    payload_sha3_256: str
    prev_envelope_hash: str
    chain_hash: str
    signature_scheme: str = "UNSIGNED_LOCAL_SHA3"


@dataclass
class MissionState:
    mission_id: str
    rng_seed: int
    inputs: MissionInputs
    schema_version: str = "1.0.0"
    status: MissionStatus = "active"
    tick: int = 0
    budget: MissionBudget = field(default_factory=MissionBudget)
    working_memory: WorkingMemory = field(default_factory=WorkingMemory)
    tool_results: list[ToolCallOutcome] = field(default_factory=list)
    artifacts: list[ArtifactRef] = field(default_factory=list)
    envelopes: list[EvidenceEnvelopeV1] = field(default_factory=list)
    termination: TerminationInfo = field(default_factory=TerminationInfo)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MissionState:
        if raw.get("schema_version") != "1.0.0" or not raw.get("mission_id"):
            raise SchemaValidationError("Invalid MissionState schema_version or mission_id")
        return cls(
            schema_version=raw["schema_version"],
            mission_id=str(raw["mission_id"]),
            status=raw.get("status", "active"),
            rng_seed=int(raw.get("rng_seed", 42)),
            tick=int(raw.get("tick", 0)),
            budget=MissionBudget(**raw.get("budget", {})),
            inputs=MissionInputs(**raw["inputs"]),
            working_memory=WorkingMemory(**raw.get("working_memory", {})),
            tool_results=[ToolCallOutcome(**r) for r in raw.get("tool_results", [])],
            artifacts=[ArtifactRef(**a) for a in raw.get("artifacts", [])],
            envelopes=[EvidenceEnvelopeV1(**e) for e in raw.get("envelopes", [])],
            termination=TerminationInfo(**raw.get("termination", {})),
        )


@dataclass(frozen=True)
class ToolContract:
    name: str
    handler: Callable[[dict[str, Any], DeterministicRNG], dict[str, Any]]
    required_inputs: dict[str, type]
    required_outputs: dict[str, type]
    capabilities: tuple[str, ...]
    side_effect: SideEffectClass = "read_only"
    timeout_ms: int = 2_500
    max_attempts: int = 2
    fallback_output: dict[str, Any] | None = None

    def validate_payload(self, payload: dict[str, Any], spec: dict[str, type], label: str) -> None:
        if not isinstance(payload, dict):
            raise SchemaValidationError(f"{self.name} {label} must be a dict")
        for key, expected_type in spec.items():
            if key not in payload or not isinstance(payload[key], expected_type):
                raise SchemaValidationError(
                    f"{self.name} {label} field '{key}' missing or not {expected_type.__name__}"
                )


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolContract] = {}

    def register(self, contract: ToolContract) -> None:
        self._tools[contract.name] = contract

    def get(self, name: str) -> ToolContract:
        if name not in self._tools:
            raise KeyError(f"Unregistered tool: {name}")
        return self._tools[name]

    def list_tools(self) -> list[str]:
        return sorted(self._tools)


class MissionSimulationRunner:
    """Resumable deterministic simulation runner with 0o700 checkpoints & JSONL trace replay."""

    def __init__(
        self,
        registry: ToolRegistry,
        storage_root: Path,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        self.registry = registry
        self.storage_root = Path(storage_root)
        self.clock_ns = clock_ns
        self.storage_root.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.storage_root, stat.S_IRWXU)

    def _mission_dir(self, mission_id: str) -> Path:
        safe_id = "".join(c for c in mission_id if c.isalnum() or c in "-_")
        if not safe_id:
            raise ValueError("Invalid mission_id")
        d = self.storage_root / safe_id
        d.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(d, stat.S_IRWXU)
        return d

    def save_checkpoint(self, state: MissionState) -> Path:
        mdir = self._mission_dir(state.mission_id)
        ckpt = mdir / f"tick-{state.tick:04d}.json"
        latest = mdir / "latest.json"
        payload = json.dumps(state.to_dict(), indent=2, sort_keys=True)
        for dst in (ckpt, latest):
            fd, tmp_name = tempfile.mkstemp(dir=mdir, prefix=".ckpt-")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            if os.name == "posix":
                os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, dst)
        return ckpt

    def resume_or_create(
        self,
        mission_id: str,
        rng_seed: int,
        objective: str,
        tasks: list[str],
        budget: MissionBudget | None = None,
    ) -> MissionState:
        latest = self._mission_dir(mission_id) / "latest.json"
        if latest.exists():
            loaded = MissionState.from_dict(json.loads(latest.read_text(encoding="utf-8")))
            if loaded.status in ("active", "paused"):
                loaded.status = "active"
                return loaded
        state = MissionState(
            mission_id=mission_id,
            rng_seed=rng_seed,
            budget=budget or MissionBudget(),
            inputs=MissionInputs(objective=objective),
            working_memory=WorkingMemory(active_phase="executing", open_tasks=list(tasks)),
        )
        self.save_checkpoint(state)
        return state

    def step(
        self,
        state: MissionState,
        tool_name: str,
        payload: dict[str, Any],
        provenance: ProvenanceClass = "SIMULATION",
        stubbed_output: dict[str, Any] | None = None,
    ) -> tuple[MissionState, dict[str, Any]]:
        if state.status != "active":
            return state, {"skipped": True, "status": state.status}

        if (
            state.tick >= state.budget.max_ticks
            or state.budget.used_tool_calls >= state.budget.max_tool_calls
        ):
            state.status = "aborted_budget"
            state.termination = TerminationInfo(
                "budget_exhausted", datetime.now(UTC).isoformat()
            )
            self.save_checkpoint(state)
            return state, {"aborted": "budget_exhausted"}

        contract = self.registry.get(tool_name)
        rng = DeterministicRNG(state.rng_seed + state.tick + 1)
        state.tick += 1
        prev_used = state.budget.used_tool_calls
        call_id = f"tc-{prev_used + 1:04d}"
        input_digest = "sha256:" + hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode()
        ).hexdigest()

        t0 = time.perf_counter()
        attempts = 0
        err_msg: str | None = None
        output: dict[str, Any] = {}
        used_fallback = False
        schema_failed = False

        try:
            contract.validate_payload(payload, contract.required_inputs, "input")
            if stubbed_output is not None:
                attempts = 1
                state.budget.used_tool_calls += 1
                output = dict(stubbed_output)
                contract.validate_payload(output, contract.required_outputs, "output")
            else:
                for attempt in range(1, max(1, contract.max_attempts) + 1):
                    attempts = attempt
                    if state.budget.used_tool_calls + 1 > state.budget.max_tool_calls:
                        state.status = "aborted_budget"
                        state.termination = TerminationInfo(
                            "tool_call_budget_exhausted", datetime.now(UTC).isoformat()
                        )
                        break
                    state.budget.used_tool_calls += 1
                    try:
                        output = contract.handler(payload, rng)
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        if elapsed_ms > contract.timeout_ms:
                            raise TimeoutError(f"{tool_name} exceeded {contract.timeout_ms}ms")
                        contract.validate_payload(output, contract.required_outputs, "output")
                        err_msg = None
                        break
                    except SchemaValidationError:
                        raise
                    except Exception as exc:
                        err_msg = f"{type(exc).__name__}: {exc}"
        except SchemaValidationError as exc:
            schema_failed = True
            attempts = max(1, attempts)
            state.budget.used_tool_calls += 1
            err_msg = f"SchemaValidationError: {exc}"

        if err_msg is not None and state.status != "aborted_budget":
            if contract.fallback_output is not None:
                output = dict(contract.fallback_output)
                used_fallback = True
            else:
                output = {"degraded": True, "error": err_msg}

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        ok = err_msg is None
        state.tool_results.append(
            ToolCallOutcome(
                call_id, tool_name, state.tick, ok, output, attempts, used_fallback, err_msg
            )
        )

        prev_hash = state.envelopes[-1].chain_hash if state.envelopes else ""
        prev_ns = state.envelopes[-1].timestamp_ns if state.envelopes else 0
        now_ns = max(self.clock_ns(), prev_ns + 1)
        payload_hash = hashlib.sha3_256(
            json.dumps(output, sort_keys=True, default=str).encode()
        ).hexdigest()
        chain_hash = hashlib.sha3_256(
            f"{prev_hash}:{now_ns}:{tool_name}:{payload_hash}".encode()
        ).hexdigest()
        state.envelopes.append(
            EvidenceEnvelopeV1(
                envelope_id=f"env-{state.tick:04d}",
                mission_id=state.mission_id,
                tick=state.tick,
                timestamp_ns=now_ns,
                provenance_class=provenance,
                source_component=tool_name,
                payload_sha3_256=payload_hash,
                prev_envelope_hash=prev_hash,
                chain_hash=chain_hash,
            )
        )

        removed_tasks: list[str] = []
        if state.working_memory.open_tasks and (ok or used_fallback):
            removed_tasks.append(state.working_memory.open_tasks.pop(0))
        if not state.working_memory.open_tasks and state.status == "active":
            has_fallbacks = any(r.used_fallback for r in state.tool_results)
            state.status = "completed_with_fallback" if has_fallbacks else "completed"
            ckpt_uri = f"checkpoints/{state.mission_id}/tick-{state.tick:04d}.json"
            state.artifacts.append(
                ArtifactRef(
                    f"art-{state.tick:04d}",
                    "diagnostic_report",
                    ckpt_uri,
                    provenance,
                )
            )
            state.termination = TerminationInfo(
                "objective_met", datetime.now(UTC).isoformat()
            )

        ckpt_path = self.save_checkpoint(state)
        trace_entry = {
            "trace_id": f"trc-{state.mission_id}",
            "seq": len(state.tool_results),
            "tick": state.tick,
            "timestamp": datetime.now(UTC).isoformat(),
            "rng_seed": state.rng_seed,
            "phase": "verify_and_route",
            "actor": "tool_router",
            "tool_call": {
                "call_id": call_id,
                "tool_name": tool_name,
                "side_effect": contract.side_effect,
                "attempt": attempts,
                "max_attempts": contract.max_attempts,
                "timeout_ms": contract.timeout_ms,
                "input_digest": input_digest,
                "recorded_input": payload,
                "recorded_output": output,
            },
            "outcome": {
                "status": "succeeded" if ok else ("fallback" if used_fallback else "failed"),
                "schema_error": schema_failed,
                "error": err_msg,
                "latency_ms": latency_ms,
                "checkpoint_ref": ckpt_path.name,
            },
            "state_diff": {
                "working_memory.open_tasks": {"removed": removed_tasks},
                "budget.used_tool_calls": {"from": prev_used, "to": state.budget.used_tool_calls},
            },
        }
        trace_file = self._mission_dir(state.mission_id) / "trace.jsonl"
        with trace_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(trace_entry, sort_keys=True) + "\n")
        return state, trace_entry

    def replay_from_trace(
        self,
        source_mission_id: str,
        replay_mission_id: str,
        tasks: list[str],
        budget: MissionBudget | None = None,
    ) -> MissionState:
        """Replay a trace using captured tool outputs without side effects."""
        src_trace = self._mission_dir(source_mission_id) / "trace.jsonl"
        records = [
            json.loads(line)
            for line in src_trace.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        seed = int(records[0]["rng_seed"]) if records else 42
        replayed = self.resume_or_create(
            replay_mission_id,
            seed,
            f"Replay of {source_mission_id}",
            tasks,
            budget,
        )
        for rec in records:
            tc = rec["tool_call"]
            stub = tc["recorded_output"] if rec["outcome"]["status"] == "succeeded" else None
            replayed, _ = self.step(
                replayed,
                tc["tool_name"],
                tc["recorded_input"],
                stubbed_output=stub,
            )
        return replayed


def register_default_toolkit_tools(registry: ToolRegistry) -> ToolRegistry:
    """Register simulation telemetry and supply-chain tools behind uniform contracts."""
    registry.register(
        ToolContract(
            name="telemetry.ping_node",
            handler=lambda inp, rng: {
                "node_id": inp["node_id"],
                "rtt_ms": round(12.0 + rng.random() * 15.0, 2),
                "packet_loss_pct": 0.0,
            },
            required_inputs={"node_id": str},
            required_outputs={"node_id": str, "rtt_ms": float, "packet_loss_pct": float},
            capabilities=("telemetry", "simulation"),
            side_effect="read_only",
            fallback_output={"node_id": "fallback-node", "rtt_ms": -1.0, "packet_loss_pct": 100.0},
        )
    )
    registry.register(
        ToolContract(
            name="telemetry.record_margin",
            handler=lambda inp, _rng: {"recorded": True, "snr_db": float(inp["snr_db"])},
            required_inputs={"snr_db": float},
            required_outputs={"recorded": bool, "snr_db": float},
            capabilities=("telemetry", "vsat"),
            side_effect="state_write",
            max_attempts=2,
            fallback_output={"recorded": False, "snr_db": 0.0},
        )
    )
    registry.register(
        ToolContract(
            name="ci.layer8_slsa_pep740",
            handler=lambda inp, _rng: check_pep740_attestation(inp["release_meta"]),
            required_inputs={"release_meta": dict},
            required_outputs={
                "package": str,
                "pep740_verified": bool,
                "has_vcs_url": bool,
                "findings": list,
            },
            capabilities=("supply_chain", "layer_8_slsa"),
            side_effect="read_only",
        )
    )
    registry.register(
        ToolContract(
            name="ci.layer9_doh_check",
            handler=lambda inp, _rng: {
                "violation": (
                    RuntimeMonitor(MonitorConfig()).inspect_connection(
                        inp["proto"], inp["remote_ip"], inp["remote_port"]
                    )
                    is not None
                ),
            },
            required_inputs={"proto": str, "remote_ip": str, "remote_port": int},
            required_outputs={"violation": bool},
            capabilities=("supply_chain", "layer_9_runtime"),
            side_effect="read_only",
        )
    )
    registry.register(
        ToolContract(
            name="ci.layer10_pypi_age_gate",
            handler=lambda inp, _rng: {"findings": analyze_pypi_release_metadata(inp["meta"])},
            required_inputs={"meta": dict},
            required_outputs={"findings": list},
            capabilities=("supply_chain", "layer_10_gist"),
            side_effect="read_only",
        )
    )
    registry.register(
        ToolContract(
            name="ci.layer11_confusables",
            handler=lambda inp, _rng: {"collisions": check_skeleton_collisions(inp["identifiers"])},
            required_inputs={"identifiers": list},
            required_outputs={"collisions": list},
            capabilities=("supply_chain", "layer_11_uts39"),
            side_effect="read_only",
        )
    )
    registry.register(
        ToolContract(
            name="ci.layer12_dns_entropy",
            handler=lambda inp, _rng: analyze_dns_subdomain_entropy(inp["fqdn"]),
            required_inputs={"fqdn": str},
            required_outputs={
                "fqdn": str,
                "suspicious": bool,
                "max_entropy": float,
                "max_label_len": int,
            },
            capabilities=("supply_chain", "layer_12_dns_c2"),
            side_effect="read_only",
        )
    )
    registry.register(
        ToolContract(
            name="ci.namespace_confusion",
            handler=lambda inp, _rng: {"findings": check_internal_prefix_on_pypi(inp["packages"])},
            required_inputs={"packages": list},
            required_outputs={"findings": list},
            capabilities=("supply_chain", "namespace_guard"),
            side_effect="read_only",
        )
    )
    registry.register(
        ToolContract(
            name="intel.hybrid_rag_lora_route",
            handler=lambda inp, _rng: HybridDecisionRouter().route_and_score(
                inp["query"], [], novelty_score=float(inp.get("novelty_score", 0.0))
            ),
            required_inputs={"query": str},
            required_outputs={
                "route_mode": str,
                "pre_disclosure_surface_score": float,
                "evidence_confidence": float,
            },
            capabilities=("intelligence", "hybrid_rag_lora"),
            side_effect="read_only",
        )
    )
    registry.register(
        ToolContract(
            name="defense.audit_ssh_pqc_posture",
            handler=lambda inp, _rng: audit_ssh_algorithms(inp["negotiated"]),
            required_inputs={"negotiated": dict},
            required_outputs={
                "cve_2026_44405_mitigated": bool,
                "hybrid_pqc_kex_present": bool,
                "status": str,
            },
            capabilities=("defense", "pqc_ssh", "cve_2026_44405"),
            side_effect="read_only",
        )
    )
    return registry


def run_baseline_evaluation_suite(work_dir: Path) -> dict[str, Any]:
    """Execute the 4-category baseline evaluation scenario suite and return telemetry summary."""
    reg = register_default_toolkit_tools(ToolRegistry())
    flaky_counter = {"calls": 0}

    def flaky_margin(inp: dict[str, Any], _rng: DeterministicRNG) -> dict[str, Any]:
        flaky_counter["calls"] += 1
        if flaky_counter["calls"] == 1:
            raise TimeoutError("simulated transient link timeout")
        return {"recorded": True, "snr_db": float(inp["snr_db"])}

    reg.register(
        ToolContract(
            name="telemetry.record_margin_flaky",
            handler=flaky_margin,
            required_inputs={"snr_db": float},
            required_outputs={"recorded": bool, "snr_db": float},
            capabilities=("telemetry",),
            side_effect="state_write",
            max_attempts=2,
            fallback_output={"recorded": False, "snr_db": 0.0},
        )
    )

    runner = MissionSimulationRunner(reg, work_dir)
    traces: list[dict[str, Any]] = []

    # Scenario 1: Happy path (ping + margin + Layer 11 confusable scan)
    s1 = runner.resume_or_create(
        "eval-msn-01",
        1001,
        "Happy path relay & supply-chain check",
        ["ping", "margin", "uts39"],
        MissionBudget(25, 40, 0, 15000),
    )
    s1, t1 = runner.step(s1, "telemetry.ping_node", {"node_id": "relay-04"})
    s1, t2 = runner.step(s1, "telemetry.record_margin", {"snr_db": 9.4})
    s1, t3 = runner.step(
        s1,
        "ci.layer11_confusables",
        {"identifiers": ["load_config", "save_state"]},
    )
    traces.extend([t1, t2, t3])

    # Scenario 2: Malformed tool payload -> schema validation catches & routes to fallback
    s2 = runner.resume_or_create(
        "eval-msn-02",
        1002,
        "Malformed payload resilience",
        ["bad_ping"],
        MissionBudget(25, 40, 0, 15000),
    )
    s2, t4 = runner.step(s2, "telemetry.ping_node", {"node_id": 99999})
    traces.append(t4)

    # Scenario 3: Transient tool timeout -> bounded retry recovers within 2 attempts
    s3 = runner.resume_or_create(
        "eval-msn-03",
        1003,
        "Transient timeout retry",
        ["flaky_margin"],
        MissionBudget(25, 40, 0, 15000),
    )
    s3, t5 = runner.step(s3, "telemetry.record_margin_flaky", {"snr_db": 7.8})
    traces.append(t5)

    # Scenario 4: Budget cap enforced -> halts deterministically at tick=1
    s4 = runner.resume_or_create(
        "eval-msn-04",
        1004,
        "Budget cap enforcement",
        ["step1", "step2", "step3"],
        MissionBudget(1, 2, 0, 5000),
    )
    s4, t6 = runner.step(s4, "telemetry.ping_node", {"node_id": "relay-01"})
    s4, _ = runner.step(s4, "telemetry.ping_node", {"node_id": "relay-02"})
    traces.append(t6)

    latencies = sorted(float(t["outcome"]["latency_ms"]) for t in traces if "outcome" in t) or [0.0]
    total_calls = sum(st.budget.used_tool_calls for st in (s1, s2, s3, s4))
    schema_failures = sum(1 for t in traces if t.get("outcome", {}).get("schema_error"))
    failed_steps = sum(1 for t in traces if t.get("outcome", {}).get("status") != "succeeded")
    retried_steps = sum(1 for t in traces if t.get("tool_call", {}).get("attempt", 1) > 1)

    scenario_checks = [
        (
            "scn-01-happy-path",
            s1.status == "completed"
            and len(s1.artifacts) == 1
            and all(r.ok for r in s1.tool_results),
            s1,
        ),
        (
            "scn-02-malformed-tool-payload",
            s2.status == "completed_with_fallback" and schema_failures == 1,
            s2,
        ),
        (
            "scn-03-transient-tool-timeout",
            s3.status == "completed" and s3.tool_results[-1].attempts == 2,
            s3,
        ),
        (
            "scn-04-budget-cap-enforced",
            s4.status == "aborted_budget"
            and s4.tick <= 1
            and s4.budget.used_tool_calls <= 2,
            s4,
        ),
    ]
    scenario_results = [
        {
            "scenario_id": sid,
            "passed": ok,
            "terminal_status": st.status,
            "ticks_used": st.tick,
            "tool_calls_used": st.budget.used_tool_calls,
            "trace_ref": f"{st.mission_id}/trace.jsonl",
        }
        for sid, ok, st in scenario_checks
    ]
    p50 = latencies[len(latencies) // 2]
    p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))]
    pass_rate = sum(1 for r in scenario_results if r["passed"]) / len(scenario_results)
    return {
        "run_id": "run-v4.0.1-20261219",
        "suite_id": "eval-mission-toolkit-v1",
        "candidate_version": "4.0.1",
        "aggregate_metrics": {
            "scenarios_total": 4,
            "task_completion_rate": sum(
                1
                for st in (s1, s2, s3, s4)
                if st.status in ("completed", "completed_with_fallback")
            )
            / 4.0,
            "assertion_pass_rate": pass_rate,
            "avg_steps_per_run": sum(st.tick for st in (s1, s2, s3, s4)) / 4.0,
            "p50_step_latency_ms": p50,
            "p95_step_latency_ms": p95,
            "tool_error_rate": round(failed_steps / max(1, len(traces)), 4),
            "retry_rate": round(retried_steps / max(1, len(traces)), 4),
            "schema_validation_failures": schema_failures,
            "budget_terminations": sum(
                1 for st in (s1, s2, s3, s4) if st.status == "aborted_budget"
            ),
            "total_tool_calls": total_calls,
            "domain_quality_score": pass_rate,
        },
        "scenario_results": scenario_results,
    }
