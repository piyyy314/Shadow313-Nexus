"""Explainable memory-aware SOC agents and conservative weighted consensus."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AgentFinding:
    agent: str
    score: float
    rationale: str
    evidence_count: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent, "score": self.score,
            "confidence": self.score, "rationale": self.rationale,
            "evidence_count": self.evidence_count,
        }


class MemoryAwareAnalyst:
    name = "analyst"

    def run(self, event: dict[str, Any], context: dict[str, Any]) -> AgentFinding:
        score = float(event.get("severity", 0.0))
        return AgentFinding(self.name, min(1.0, max(0.0, score)),
                            "Current event severity; no model confidence is invented.", 1)


class MemoryAwareHunter:
    name = "hunter"

    def run(self, event: dict[str, Any], context: dict[str, Any]) -> AgentFinding:
        history = context.get("entity_history", [])
        tactics = {item.get("tactic") for item in history if item.get("tactic")}
        current = event.get("tactic")
        recurrence = sum(1 for item in history if current and item.get("tactic") == current)
        score = min(1.0, 0.15 * min(len(history), 4) + 0.2 * min(recurrence, 3))
        rationale = f"{len(history)} prior entity events; {len(tactics)} distinct historical tactics."
        return AgentFinding(self.name, score, rationale, len(history))


class MemoryAwarePredictor:
    name = "predictor"

    def run(self, event: dict[str, Any], context: dict[str, Any]) -> AgentFinding:
        similar = context.get("similar_events", [])
        high_similarity = [item for item in similar if item.get("similarity", 0) >= 0.85]
        score = min(1.0, 0.2 * len(high_similarity))
        return AgentFinding(self.name, score,
                            f"{len(high_similarity)} similar events at cosine similarity >= 0.85.",
                            len(high_similarity))


class WeightedConsensus:
    """Weighted risk aggregation; weights are bounded and updated only from labels."""

    def __init__(self, weights: dict[str, float] | None = None, threshold: float = 0.75):
        self.weights = dict(weights or {"analyst": 1.0, "hunter": 1.2, "predictor": 1.0})
        self.threshold = threshold
        if not 0 < threshold <= 1 or any(not 0.1 <= w <= 3.0 for w in self.weights.values()):
            raise ValueError("invalid threshold or agent weight")

    def decide(self, findings: list[AgentFinding]) -> dict[str, Any]:
        if not findings:
            raise ValueError("at least one agent finding is required")
        total = weight_sum = 0.0
        for finding in findings:
            weight = self.weights.get(finding.agent, 1.0)
            total += finding.score * weight
            weight_sum += weight
        score = total / weight_sum
        return {
            "risk_score": round(score, 4),
            "risk_level": "HIGH" if score >= self.threshold else "REVIEW",
            "recommendation": "open_investigation" if score >= self.threshold else "continue_monitoring",
            "automated_containment": False,
            "threshold": self.threshold,
        }

    def apply_feedback(self, agent: str, correct: bool, learning_rate: float = 0.05) -> float:
        if agent not in self.weights:
            raise KeyError(agent)
        if not 0 < learning_rate <= 0.2:
            raise ValueError("learning_rate must be in (0, 0.2]")
        factor = 1 + learning_rate if correct else 1 - learning_rate
        self.weights[agent] = min(3.0, max(0.1, self.weights[agent] * factor))
        return self.weights[agent]


class MemoryAwareSwarm:
    def __init__(self, consensus: WeightedConsensus | None = None):
        self.agents = [MemoryAwareAnalyst(), MemoryAwareHunter(), MemoryAwarePredictor()]
        self.consensus = consensus or WeightedConsensus()

    def run(self, event: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        findings = [agent.run(event, context) for agent in self.agents]
        return {
            "findings": [finding.as_dict() for finding in findings],
            "consensus": self.consensus.decide(findings),
            "memory_context": {
                "history_count": context.get("history_count", 0),
                "similar_count": context.get("similar_count", 0),
                "memory_available": context.get("memory_available", False),
            },
        }
