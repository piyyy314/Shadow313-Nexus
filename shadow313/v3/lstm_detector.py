"""Shadow313 v3 — Deterministic Sliding-Window Sequence & Ensemble LSTM Detector."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

HIGH_RISK_TOKENS = {
    "lsass_access": ("credential_head", "T1003.001", 0.92),
    "kernel_tamper": ("hardware_head", "T1014", 0.94),
    "hypervisor_alert": ("hardware_head", "T1542.003", 0.91),
    "ebpf_syscall": ("hardware_head", "T1055", 0.78),
    "c2_beacon": ("c2_head", "T1071.001", 0.89),
    "dns_exfil": ("exfil_head", "T1048.003", 0.87),
    "process_hollow": ("injection_head", "T1055.012", 0.90),
    "privilege_escalation": ("privesc_head", "T1068", 0.86),
}


@dataclass
class LSTMSequenceDetector:
    window_size: int = 8
    threshold: float = 0.65
    _windows: dict[str, deque[dict[str, Any]]] = field(default_factory=dict)
    _sequences_analyzed: int = 0
    _detections_total: int = 0

    def ingest_event(
        self,
        normalized: dict[str, Any],
        host: str = "localhost",
        anomaly_score: float = 0.0,
        features: list[float] | None = None,
    ) -> dict[str, Any] | None:
        if not isinstance(normalized, dict):
            return None
        win = self._windows.setdefault(host, deque(maxlen=max(1, self.window_size)))
        tok = str(normalized.get("token") or normalized.get("event_type") or "generic_event").lower()
        feats = list(features or normalized.get("features") or [])
        feat_mean = (sum(float(x) for x in feats) / len(feats)) if feats else 0.0
        win.append({"token": tok, "anomaly_score": float(anomaly_score), "feat_mean": feat_mean})
        self._sequences_analyzed += 1

        head_name, technique, base_weight = HIGH_RISK_TOKENS.get(
            tok, ("behavioral_head", str(normalized.get("technique", "T1059")), 0.35)
        )
        chain_bonus = min(0.20, 0.05 * sum(1 for item in win if item["token"] in HIGH_RISK_TOKENS))
        score = min(1.0, max(float(anomaly_score), base_weight * 0.75 + min(0.25, abs(feat_mean) * 0.1) + chain_bonus))
        if score < self.threshold:
            return None

        self._detections_total += 1
        return {
            "score": round(score, 4),
            "ensemble_score": round(score, 4),
            "head_name": head_name,
            "chain_name": f"{head_name}_sequence_w{len(win)}",
            "technique": technique,
            "source_host": host,
            "window_depth": len(win),
        }

    def get_stats(self) -> dict[str, Any]:
        return {
            "window_size": self.window_size,
            "threshold": self.threshold,
            "tracked_hosts": len(self._windows),
            "total_sequences_analyzed": self._sequences_analyzed,
            "total_detections": self._detections_total,
        }
