"""Shadow313 v4 — 3-Stage Predictive Vulnerability Pipeline & Hybrid RAG+LoRA Decision Router.

Implements the architecture from Shadow313 Predictive Pipeline (RAG vs LoRA):
  Stage 1: EvidenceIngestor (quality-scored telemetry with monotonic timestamp_ns & provenance)
  Stage 2: AttackCooccurrenceMapper (MITRE ATT&CK kill-chain position & technique adjacency)
  Stage 3: PreDisclosureExploitScorer + HybridDecisionRouter (routes fresh CVE/IOC queries to RAG,
           stable triage formatting to LoRA/SFT, and zero-day/multi-stage chains to HYBRID_RAG_LORA).
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any, Literal

RouteMode = Literal["RAG_RETRIEVAL", "LORA_BEHAVIORAL", "HYBRID_RAG_LORA"]
ProvenanceTag = Literal["CONFIRMED", "SIMULATION", "DEMO"]

_CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_TECHNIQUE_STAGE: dict[str, tuple[str, int, tuple[str, ...]]] = {
    "T1595": ("reconnaissance", 1, ("T1190",)),
    "T1190": ("initial_access", 2, ("T1059", "T1505.003")),
    "T1566.001": ("initial_access", 2, ("T1059", "T1204")),
    "T1059": ("execution", 3, ("T1055", "T1055.012", "T1003.001")),
    "T1055.012": ("defense_evasion", 4, ("T1562.001", "T1070.001", "T1071.001")),
    "T1562.001": ("defense_evasion", 4, ("T1070.001", "T1486")),
    "T1070.001": ("defense_evasion", 4, ("T1048.003",)),
    "T1558.003": ("credential_access", 5, ("T1021", "T1078")),
    "T1003.001": ("credential_access", 5, ("T1078", "T1021")),
    "T1071.001": ("command_and_control", 6, ("T1048.003", "T1486")),
    "T1071.004": ("command_and_control", 6, ("T1048.003",)),
    "T1048.003": ("exfiltration", 7, ("T1486",)),
    "T1195.002": ("initial_access", 2, ("T1059", "T1071.004")),
}

_SOURCE_RELIABILITY = {
    "cisa_kev": 0.98,
    "nvd_cve": 0.92,
    "epss_feed": 0.90,
    "mitre_stix": 0.94,
    "session_confirmed": 0.95,
    "threat_intel": 0.85,
    "synthetic_sim": 0.60,
}


@dataclass(frozen=True)
class IngestedEvidence:
    evidence_id: str
    source_category: str
    raw_text: str
    techniques: tuple[str, ...]
    epss_score: float
    in_kev: bool
    quality_score: float
    timestamp_ns: int
    provenance_class: ProvenanceTag = "CONFIRMED"


class EvidenceIngestor:
    """Stage 1 — Normalizes and quality-scores raw security evidence deterministically."""

    def __init__(self) -> None:
        self._last_ns = 0

    def ingest(
        self,
        source_category: str,
        raw_text: str,
        techniques: list[str] | None = None,
        epss_score: float = 0.0,
        in_kev: bool = False,
        provenance_class: ProvenanceTag = "CONFIRMED",
    ) -> IngestedEvidence:
        now_ns = max(time.time_ns(), self._last_ns + 1)
        self._last_ns = now_ns
        base_rel = _SOURCE_RELIABILITY.get(source_category.lower(), 0.70)
        techs = tuple(sorted({t.strip().upper() for t in (techniques or []) if t.strip()}))
        completeness_bonus = 0.05 if techs else 0.0
        quality = round(min(1.0, base_rel * 0.85 + min(0.10, float(epss_score) * 0.10) + completeness_bonus), 4)
        ev_id = "ev-" + hashlib.sha3_256(f"{source_category}:{now_ns}:{raw_text[:128]}".encode()).hexdigest()[:12]
        return IngestedEvidence(
            evidence_id=ev_id,
            source_category=source_category,
            raw_text=raw_text,
            techniques=techs,
            epss_score=round(max(0.0, min(1.0, float(epss_score))), 4),
            in_kev=bool(in_kev),
            quality_score=quality,
            timestamp_ns=now_ns,
            provenance_class=provenance_class,
        )


class AttackCooccurrenceMapper:
    """Stage 2 — Maps techniques to kill-chain depth and predicts next co-occurring TTPs."""

    def map_evidence(self, evidence_items: list[IngestedEvidence]) -> dict[str, Any]:
        observed: set[str] = set()
        for item in evidence_items:
            observed.update(item.techniques)

        stages: list[int] = []
        predicted_next: set[str] = set()
        tactics: set[str] = set()
        for tech in sorted(observed):
            tactic, depth, neighbors = _TECHNIQUE_STAGE.get(tech, ("unknown", 3, ()))
            tactics.add(tactic)
            stages.append(depth)
            for nxt in neighbors:
                if nxt not in observed:
                    predicted_next.add(nxt)

        max_depth = max(stages) if stages else 0
        progression_ratio = round(max_depth / 7.0, 4)
        return {
            "observed_techniques": sorted(observed),
            "tactics": sorted(tactics),
            "max_killchain_stage": max_depth,
            "progression_ratio": progression_ratio,
            "predicted_next_techniques": sorted(predicted_next),
        }


@dataclass
class HybridDecisionRouter:
    """Stage 3 — Routes queries across RAG, LoRA, or Hybrid RAG+LoRA with pre-disclosure RCE scoring."""

    ingestor: EvidenceIngestor = field(default_factory=EvidenceIngestor)
    mapper: AttackCooccurrenceMapper = field(default_factory=AttackCooccurrenceMapper)

    def route_and_score(
        self,
        query: str,
        evidence_items: list[IngestedEvidence],
        novelty_score: float = 0.0,
    ) -> dict[str, Any]:
        mapping = self.mapper.map_evidence(evidence_items)
        has_cve_or_ioc = bool(_CVE_PATTERN.search(query)) or any(
            k in query.lower() for k in ("kev", "epss", "latest", "feed", "stix", "advisory")
        )
        is_novel_or_multistage = novelty_score >= 0.55 or len(mapping["observed_techniques"]) >= 2 or "zero-day" in query.lower()

        if is_novel_or_multistage and (has_cve_or_ioc or evidence_items):
            mode: RouteMode = "HYBRID_RAG_LORA"
            rationale = "Multi-signal / novel chain requires fresh RAG evidence grounded by LoRA behavioral reasoning."
        elif has_cve_or_ioc:
            mode = "RAG_RETRIEVAL"
            rationale = "Query depends on volatile CVE/KEV/EPSS/STIX facts best served by indexed retrieval."
        else:
            mode = "LORA_BEHAVIORAL"
            rationale = "Query requests stable Shadow313 triage/remediation structure without volatile external lookups."

        max_epss = max((e.epss_score for e in evidence_items), default=0.0)
        any_kev = any(e.in_kev for e in evidence_items)
        mean_quality = (
            sum(e.quality_score for e in evidence_items) / len(evidence_items)
            if evidence_items
            else 0.5
        )
        surface_score = min(
            1.0,
            round(
                0.35 * max_epss
                + (0.25 if any_kev else 0.0)
                + 0.25 * mapping["progression_ratio"]
                + 0.15 * max(0.0, min(1.0, float(novelty_score))),
                4,
            ),
        )
        return {
            "route_mode": mode,
            "rationale": rationale,
            "pre_disclosure_surface_score": surface_score,
            "evidence_confidence": round(mean_quality, 4),
            "killchain_mapping": mapping,
            "provenance_classes": sorted({e.provenance_class for e in evidence_items}) or ["UNVERIFIED"],
        }
