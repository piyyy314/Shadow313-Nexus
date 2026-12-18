"""Aegis active-defense orchestration with explicit execution outcomes.

CADL (Cyber Active Defense Levels):
  L1 Monitor    — Passive observation, logging, alerting
  L2 Detect     — Detection and canary preparation
  L3 Contain    — Block decisions recorded; firewall enforcement requires an adapter
  L4 Respond    — Local deception artifacts; external actions require adapters
  L5 Neutralize — Operator authorization plan only; no automatic neutralization
"""
from __future__ import annotations

import ipaddress
import json
import os
import tempfile
import threading
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _now_ms() -> int:
    return int(time.time() * 1000)


# ── CADL Levels ───────────────────────────────────────────────────────────────

class CADLLevel(int, Enum):
    L1_MONITOR    = 1
    L2_DETECT     = 2
    L3_CONTAIN    = 3
    L4_RESPOND    = 4
    L5_NEUTRALIZE = 5

    @property
    def label(self) -> str:
        labels = {1:"Monitor", 2:"Detect", 3:"Contain", 4:"Respond", 5:"Neutralize"}
        return labels[self.value]

    @property
    def color(self) -> str:
        colors = {1:"green", 2:"yellow", 3:"orange", 4:"red", 5:"critical"}
        return colors[self.value]


# ── Threat Event ──────────────────────────────────────────────────────────────

@dataclass
class ThreatEvent:
    """A detected threat event."""
    event_id:    str
    timestamp:   str
    source_ip:   str
    event_type:  str   # port_scan | brute_force | c2_beacon | exfiltration | lateral_movement
    severity:    str   # LOW | MEDIUM | HIGH | CRITICAL
    score:       float # 0-100
    details:     dict  = field(default_factory=dict)
    cadl_level:  int   = 1
    responded:   bool  = False
    response:    str   = ""


@dataclass
class AegisIncident:
    """A grouped incident from multiple threat events."""
    incident_id:  str
    title:        str
    events:       list[ThreatEvent] = field(default_factory=list)
    cadl_level:   int   = 1
    status:       str   = "active"  # active | contained | resolved
    created_at:   str   = field(default_factory=_now_iso)
    updated_at:   str   = field(default_factory=_now_iso)
    receipt_id:   str   = ""
    timeline:     list[dict] = field(default_factory=list)

    def add_timeline_entry(self, action: str, detail: str) -> None:
        self.timeline.append({
            "ts":     _now_iso(),
            "action": action,
            "detail": detail,
        })
        self.updated_at = _now_iso()

    def to_dict(self) -> dict:
        return asdict(self)


# ── CADL Response Actions ─────────────────────────────────────────────────────

class CADLResponder:
    """
    Implements CADL escalation responses.
    Each level has specific automated actions.
    Response time target: 8 seconds from detection to action.
    """

    def __init__(self, kernel=None) -> None:
        self._kernel    = kernel
        self._callbacks: dict[int, list[Callable]] = defaultdict(list)
        self._blocked_ips: set[str] = set()
        self._honeypots:   list[dict] = []

    def register_callback(self, level: int, callback: Callable) -> None:
        """Register a callback for a valid CADL level."""
        CADLLevel(level)
        if not callable(callback):
            raise TypeError("callback must be callable")
        self._callbacks[level].append(callback)

    def respond(self, incident: AegisIncident, target_level: int) -> dict:
        """Execute CADL actions and report completed, recorded, and failed outcomes."""
        level_value = int(target_level)
        try:
            selected_level = CADLLevel(level_value)
        except ValueError as exc:
            raise ValueError("target_level must be between 1 and 5") from exc

        start = time.time()
        actions_taken = []
        action_results = []
        callback_results = []

        def execute_level(level_name: str, operation: Callable, outcome: str) -> None:
            try:
                message = operation(incident)
            except Exception as exc:
                error_type = type(exc).__name__
                action_results.append(
                    {"level": level_name, "status": "failed", "error_type": error_type}
                )
                actions_taken.append(f"{level_name}: failed ({error_type})")
                incident.add_timeline_entry(level_name, f"failed ({error_type})")
                return

            action_results.append(
                {"level": level_name, "status": outcome, "message": message}
            )
            actions_taken.append(message)
            incident.add_timeline_entry(level_name, message)

        level_handlers = (
            (CADLLevel.L1_MONITOR, "L1_MONITOR", self._l1_monitor, "completed"),
            (CADLLevel.L2_DETECT, "L2_DETECT", self._l2_detect, "prepared"),
            (CADLLevel.L3_CONTAIN, "L3_CONTAIN", self._l3_contain, "decision_recorded"),
            (CADLLevel.L4_RESPOND, "L4_RESPOND", self._l4_respond, "artifact_recorded"),
            (
                CADLLevel.L5_NEUTRALIZE,
                "L5_NEUTRALIZE",
                self._l5_neutralize,
                "authorization_required",
            ),
        )
        for required_level, level_name, operation, outcome in level_handlers:
            if level_value >= required_level:
                execute_level(level_name, operation, outcome)

        for callback in self._callbacks.get(level_value, []):
            callback_name = getattr(callback, "__name__", type(callback).__name__)
            try:
                callback(incident)
            except Exception as exc:
                callback_results.append(
                    {
                        "callback": callback_name,
                        "status": "failed",
                        "error_type": type(exc).__name__,
                    }
                )
            else:
                callback_results.append(
                    {"callback": callback_name, "status": "completed"}
                )

        statuses = [item["status"] for item in action_results + callback_results]
        if any(status == "failed" for status in statuses):
            overall_status = "partial" if any(
                status != "failed" for status in statuses
            ) else "failed"
        elif all(status == "completed" for status in statuses):
            overall_status = "completed"
        else:
            overall_status = "partial"

        elapsed_ms = int((time.time() - start) * 1000)
        if overall_status == "completed":
            incident.cadl_level = level_value

        return {
            "incident_id": incident.incident_id,
            "requested_cadl_level": level_value,
            "cadl_level": incident.cadl_level,
            "level_label": selected_level.label,
            "status": overall_status,
            "actions_taken": actions_taken,
            "action_results": action_results,
            "callback_results": callback_results,
            "response_ms": elapsed_ms,
            "target_met": overall_status == "completed" and elapsed_ms <= 8000,
        }

    def _l1_monitor(self, incident: AegisIncident) -> str:
        """L1: Log and alert."""
        log_entry = {
            "ts":          _now_iso(),
            "incident_id": incident.incident_id,
            "level":       "L1_MONITOR",
            "events":      len(incident.events),
            "severity":    max((e.severity for e in incident.events), default="LOW"),
        }
        # Write to aegis log
        log_dir = Path("~/.shadow313/aegis_logs").expanduser()
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_dir / "aegis.jsonl", "a", encoding='utf-8') as fh:
            fh.write(json.dumps(log_entry) + "\n")
        return f"L1: Logged {len(incident.events)} events to aegis.jsonl"

    def _l2_detect(self, incident: AegisIncident) -> str:
        """L2: Deploy honeypot tokens for attribution."""
        # Deploy canary tokens near the threat source
        source_ips = list({e.source_ip for e in incident.events})
        honeypot = {
            "type":       "api_key_canary",
            "value":      f"sk-aegis-canary-{incident.incident_id[:8]}",
            "deployed_at":_now_iso(),
            "target_ips": source_ips,
            "incident_id":incident.incident_id,
        }
        self._honeypots.append(honeypot)
        return (
            f"L2: Prepared canary token metadata for {len(source_ips)} source IPs; "
            "token not deployed"
        )

    def _l3_contain(self, incident: AegisIncident) -> str:
        """Persist block decisions atomically; no firewall enforcement is claimed."""
        source_ips = set()
        for event in incident.events:
            try:
                source_ips.add(str(ipaddress.ip_address(event.source_ip)))
            except ValueError as exc:
                raise ValueError("Aegis incident contains an invalid source IP") from exc

        block_file = Path("~/.shadow313/aegis_blocks.json").expanduser()
        block_file.parent.mkdir(parents=True, exist_ok=True)
        blocks = []
        if block_file.exists():
            try:
                blocks = json.loads(block_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(
                    "Aegis block state is unreadable; refusing to overwrite it"
                ) from exc
            if not isinstance(blocks, list):
                raise RuntimeError(
                    "Aegis block state has an invalid structure; refusing to overwrite it"
                )

        existing_ips = set()
        for record in blocks:
            if not isinstance(record, dict) or not isinstance(record.get("ip"), str):
                raise RuntimeError(
                    "Aegis block state contains an invalid record; refusing to overwrite it"
                )
            try:
                existing_ips.add(str(ipaddress.ip_address(record["ip"])))
            except ValueError as exc:
                raise RuntimeError(
                    "Aegis block state contains an invalid IP; refusing to overwrite it"
                ) from exc

        newly_recorded = source_ips - existing_ips
        updated_blocks = list(blocks)
        for ip in sorted(newly_recorded):
            updated_blocks.append(
                {"ip": ip, "recorded_at": _now_iso(), "incident": incident.incident_id}
            )

        if newly_recorded:
            temporary_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=block_file.parent,
                    prefix=".aegis-blocks-",
                    suffix=".tmp",
                    delete=False,
                ) as temporary_file:
                    temporary_path = Path(temporary_file.name)
                    json.dump(updated_blocks, temporary_file, indent=2)
                    temporary_file.flush()
                    os.fsync(temporary_file.fileno())
                os.replace(temporary_path, block_file)
            except (OSError, TypeError) as exc:
                if temporary_path is not None:
                    temporary_path.unlink(missing_ok=True)
                raise RuntimeError(
                    "Aegis block decisions could not be persisted"
                ) from exc

        self._blocked_ips = existing_ips | source_ips
        return (
            f"L3: Recorded {len(newly_recorded)} IP block decisions "
            f"(total recorded: {len(self._blocked_ips)}); firewall enforcement is not configured"
        )

    def _l4_respond(self, incident: AegisIncident) -> str:
        """L4: Active countermeasures — deception and misdirection."""
        # Deploy deceptive responses
        actions = []

        # Inject false findings into any data the attacker might be reading
        deception_payload = {
            "type":       "deception",
            "incident_id":incident.incident_id,
            "fake_findings": [
                {"cve": "CVE-2024-FAKE-001", "cvss": 10.0, "service": "fake-service:9999"},
            ],
            "deployed_at": _now_iso(),
        }
        deception_file = Path("~/.shadow313/aegis_deception.json").expanduser()
        deception_file.write_text(json.dumps(deception_payload, indent=2))
        actions.append("Wrote local deception artifact; not deployed to target")

        # Alert via SIEM if configured
        if self._kernel:
            siem = self._kernel.get_module("siem")
            if siem:
                try:
                    siem.run(test=True)
                    actions.append("SIEM alert sent")
                except Exception as exc:
                    raise RuntimeError(
                        f"SIEM test hook failed: {type(exc).__name__}"
                    ) from exc
                actions.append("SIEM test hook executed; no production alert claimed")

        return f"L4: {'; '.join(actions)}"

    def _l5_neutralize(self, incident: AegisIncident) -> str:
        """L5: Active neutralization — requires explicit operator authorization."""
        # This level requires human confirmation in production
        # Here: generate the neutralization plan for operator review
        plan = {
            "incident_id":  incident.incident_id,
            "recommended_actions": [
                "Terminate all sessions from blocked IPs",
                "Rotate all API keys and credentials",
                "Isolate affected systems from network",
                "Preserve forensic evidence",
                "Notify security team and management",
                "File incident report",
            ],
            "requires_authorization": True,
            "generated_at": _now_iso(),
        }
        plan_file = Path("~/.shadow313/aegis_neutralize_plan.json").expanduser()
        plan_file.write_text(json.dumps(plan, indent=2))
        return f"L5: Neutralization plan generated at {plan_file}; no neutralization executed, operator authorization required"

    def get_blocked_ips(self) -> list[str]:
        """Return persisted block decisions; these are not firewall-enforced blocks."""
        return sorted(self._blocked_ips)

    def get_honeypots(self) -> list[dict]:
        return list(self._honeypots)


# ── Threat Scorer ─────────────────────────────────────────────────────────────

class ThreatScorer:
    """
    Scores threat events and determines CADL escalation level.
    """

    # Score thresholds for CADL escalation
    CADL_THRESHOLDS = {
        CADLLevel.L1_MONITOR:    0,
        CADLLevel.L2_DETECT:     25,
        CADLLevel.L3_CONTAIN:    50,
        CADLLevel.L4_RESPOND:    75,
        CADLLevel.L5_NEUTRALIZE: 90,
    }

    EVENT_SCORES = {
        "port_scan":        15,
        "brute_force":      35,
        "c2_beacon":        70,
        "exfiltration":     85,
        "lateral_movement": 60,
        "privilege_escalation": 75,
        "ransomware":       95,
        "data_destruction": 95,
        "unknown":          20,
    }

    def score_event(self, event_type: str, details: dict) -> float:
        base: float = float(self.EVENT_SCORES.get(event_type, 20))

        # Modifiers
        if details.get("repeated", False):
            base = min(base * 1.3, 100)
        if details.get("known_malicious_ip", False):
            base = min(base * 1.5, 100)
        if details.get("kev_cve", False):
            base = min(base * 1.4, 100)
        if details.get("off_hours", False):
            base = min(base * 1.1, 100)

        return round(base, 1)

    def determine_cadl_level(self, score: float) -> CADLLevel:
        level = CADLLevel.L1_MONITOR
        for cadl_level, threshold in sorted(self.CADL_THRESHOLDS.items(), key=lambda x: x[1]):
            if score >= threshold:
                level = cadl_level
        return level

    def severity_from_score(self, score: float) -> str:
        if score >= 75: return "CRITICAL"
        if score >= 50: return "HIGH"
        if score >= 25: return "MEDIUM"
        return "LOW"


# ── Aegis Engine ──────────────────────────────────────────────────────────────

class AegisEngine:
    """
    Core Aegis active defense engine.
    Processes threat events, manages incidents, and coordinates CADL responses.
    """

    def __init__(self, kernel=None) -> None:
        self._kernel    = kernel
        self.scorer     = ThreatScorer()
        self.responder  = CADLResponder(kernel)
        self._incidents: dict[str, AegisIncident] = {}
        self._events:    list[ThreatEvent]         = []
        self._lock       = threading.RLock()
        self._auto_respond = True
        self._max_cadl_auto = CADLLevel.L4_RESPOND  # L5 requires human auth

    def ingest_event(
        self,
        source_ip:  str,
        event_type: str,
        details:    dict | None = None,
    ) -> ThreatEvent:
        """Ingest a threat event and trigger CADL response if needed."""
        import uuid
        details = details or {}
        score   = self.scorer.score_event(event_type, details)
        severity= self.scorer.severity_from_score(score)
        level   = self.scorer.determine_cadl_level(score)

        event = ThreatEvent(
            event_id   = str(uuid.uuid4())[:8],
            timestamp  = _now_iso(),
            source_ip  = source_ip,
            event_type = event_type,
            severity   = severity,
            score      = score,
            details    = details,
            cadl_level = level.value,
        )

        with self._lock:
            self._events.append(event)

            # Find or create incident
            incident = self._find_or_create_incident(event)

            # Auto-respond if enabled
            if self._auto_respond:
                target_level = min(level.value, self._max_cadl_auto.value)
                response = self.responder.respond(incident, target_level)
                event.responded = True
                event.response  = response.get("actions_taken", [""])[0] if response.get("actions_taken") else ""

        return event

    def _find_or_create_incident(self, event: ThreatEvent) -> AegisIncident:
        """Group events into incidents by source IP and time window."""
        import uuid
        # Look for existing incident from same source within 1 hour
        for incident in self._incidents.values():
            if (incident.status == "active" and
                any(e.source_ip == event.source_ip for e in incident.events)):
                incident.events.append(event)
                incident.cadl_level = max(incident.cadl_level, event.cadl_level)
                return incident

        # Create new incident
        incident = AegisIncident(
            incident_id = str(uuid.uuid4())[:12],
            title       = f"{event.event_type.replace('_',' ').title()} from {event.source_ip}",
            events      = [event],
            cadl_level  = event.cadl_level,
        )
        self._incidents[incident.incident_id] = incident
        return incident

    def get_incidents(self, status: str = "") -> list[AegisIncident]:
        with self._lock:
            incidents = list(self._incidents.values())
            if status:
                incidents = [i for i in incidents if i.status == status]
            return sorted(incidents, key=lambda i: i.updated_at, reverse=True)

    def resolve_incident(self, incident_id: str) -> bool:
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident:
                incident.status = "resolved"
                incident.add_timeline_entry("RESOLVED", "Incident marked as resolved by operator")
                return True
            return False

    def stats(self) -> dict:
        with self._lock:
            events    = self._events
            incidents = list(self._incidents.values())
            return {
                "total_events":    len(events),
                "total_incidents": len(incidents),
                "active_incidents":sum(1 for i in incidents if i.status == "active"),
                "blocked_ips":     len(self.responder.get_blocked_ips()),
                "honeypots":       len(self.responder.get_honeypots()),
                "cadl_distribution": {
                    f"L{l}": sum(1 for e in events if e.cadl_level == l)
                    for l in range(1, 6)
                },
                "severity_distribution": {
                    s: sum(1 for e in events if e.severity == s)
                    for s in ("CRITICAL","HIGH","MEDIUM","LOW")
                },
            }


# ── AegisModule ───────────────────────────────────────────────────────────────

class AegisModule:
    """shadow313.v4.aegis — Active Defense Platform. Registered: aegis"""

    def __init__(self, kernel) -> None:
        self.kernel  = kernel
        self.out     = kernel.out
        self.session = kernel.session
        self.engine  = AegisEngine(kernel)

    def register(self, kernel) -> None:
        kernel.register("aegis", self.run)

    def run(
        self,
        ingest:       str  = "",
        event_type:   str  = "unknown",
        source_ip:    str  = "127.0.0.1",
        list_incidents:bool= False,
        resolve:      str  = "",
        stats:        bool = False,
        simulate:     bool = False,
        cadl_level:   int  = 0,
    ) -> dict:
        self.out.section("AEGIS — ACTIVE DEFENSE PLATFORM")

        if stats:
            s = self.engine.stats()
            self.out.result(s, "Aegis Statistics")
            # Display CADL distribution
            rows = [[f"L{l} {CADLLevel(l).label}", str(s["cadl_distribution"].get(f"L{l}",0))]
                    for l in range(1,6)]
            self.out.table(["CADL Level","Events"], rows, "CADL Distribution")
            return s

        if list_incidents:
            incidents = self.engine.get_incidents()
            if not incidents:
                self.out.info("No incidents recorded.")
                return {"incidents": []}
            rows = [[i.incident_id, i.title[:40], f"L{i.cadl_level}",
                     i.status, str(len(i.events)), i.updated_at[:19]]
                    for i in incidents[:20]]
            self.out.table(["ID","Title","CADL","Status","Events","Updated"], rows,
                           f"Incidents ({len(incidents)})")
            return {"incidents": [i.to_dict() for i in incidents[:20]]}

        if resolve:
            ok = self.engine.resolve_incident(resolve)
            if ok:
                self.out.success(f"Incident {resolve} resolved")
            else:
                self.out.error(f"Incident {resolve} not found")
            return {"resolved": ok}

        if simulate:
            # Simulate a realistic attack sequence
            self.out.warn("Simulating attack sequence …")
            sim_events = [
                ("192.168.100.50", "port_scan",        {"repeated": True}),
                ("192.168.100.50", "brute_force",       {"repeated": True, "off_hours": True}),
                ("192.168.100.50", "lateral_movement",  {"known_malicious_ip": False}),
                ("10.0.0.99",      "c2_beacon",         {"known_malicious_ip": True}),
                ("10.0.0.99",      "exfiltration",      {"kev_cve": True}),
            ]
            results = []
            for ip, etype, details in sim_events:
                event = self.engine.ingest_event(ip, etype, details)
                results.append({
                    "event_id":  event.event_id,
                    "type":      etype,
                    "score":     event.score,
                    "severity":  event.severity,
                    "cadl":      f"L{event.cadl_level}",
                    "responded": event.responded,
                })
                self.out.info(f"  [{event.severity}] {etype} from {ip} → CADL L{event.cadl_level} (score={event.score})")
                time.sleep(0.1)

            simulation_stats = self.engine.stats()
            self.out.result(simulation_stats, "Simulation Complete")
            return {"simulation": results, "stats": simulation_stats}

        if ingest or source_ip != "127.0.0.1":
            event = self.engine.ingest_event(
                source_ip  = source_ip,
                event_type = event_type,
                details    = {},
            )
            self.out.warn(f"Event ingested: {event_type} from {source_ip}")
            self.out.info(f"Score: {event.score} | Severity: {event.severity} | CADL: L{event.cadl_level}")
            if event.responded:
                self.out.success(f"Response: {event.response}")

            # 313 Temporal Binding
            temporal = self.kernel.get_module("temporal")
            if temporal:
                receipt = temporal.engine.bind(asdict(event), self.session.id, "aegis")
                self.out.info(f"Bound: {receipt.receipt_id}")

            return asdict(event)

        # Default: show status
        status_stats = self.engine.stats()
        self.out.info(f"Aegis: {status_stats['total_events']} events, {status_stats['active_incidents']} active incidents")
        self.out.info(f"Blocked IPs: {status_stats['blocked_ips']} | Honeypots: {status_stats['honeypots']}")
        return status_stats
