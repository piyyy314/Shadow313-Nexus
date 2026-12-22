"""Baseline-trained anomaly detection for ShiatoAli SOC telemetry.

Uses scikit-learn IsolationForest. Baselines must be explicitly selected by
an analyst; absence of a signature alert is not treated as a benign label.
Scores are relative anomaly indicators, never probabilities or attribution.
"""

from __future__ import annotations

import hashlib
import math
import re
from datetime import UTC, datetime
from typing import Any

MODEL_NAME = "shiatoali-isolation-forest"
MODEL_VERSION = "1.0.0"
FEATURE_SCHEMA = "shiatoali-event-features-v1"
MINIMUM_BASELINE_EVENTS = 30
MAXIMUM_BASELINE_EVENTS = 5_000
_ESTIMATORS = 200
_TOKEN = re.compile(r"[a-zA-Z0-9_./:-]{2,}")
_SUSPICIOUS_MARKERS = (
    "encodedcommand",
    "frombase64string",
    "downloadstring",
    "invoke-expression",
    "invoke-webrequest",
    "bitsadmin",
    "certutil",
    "rundll32",
    "regsvr32",
    "mshta",
    "wmic",
    "schtasks",
    "mimikatz",
    "nmap",
    "masscan",
    "net user",
    "whoami",
    "curl ",
    "wget ",
)


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError("every event must have an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("event timestamp must be valid ISO-8601") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _bucket(value: Any, *, namespace: str, buckets: int = 8) -> list[float]:
    normalized = str(value or "unknown").strip().casefold()
    digest = hashlib.blake2b(
        f"{namespace}:{normalized}".encode(),
        digest_size=8,
    ).digest()
    index = int.from_bytes(digest, "big") % buckets
    vector = [0.0] * buckets
    vector[index] = 1.0
    return vector


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def event_features(event: dict[str, Any]) -> list[float]:
    """Create a fixed-size, deterministic feature vector without identity fields."""
    if not isinstance(event, dict):
        raise ValueError("event must be an object")
    observed = _timestamp(event.get("timestamp"))
    message = event.get("message", "")
    if not isinstance(message, str):
        raise ValueError("event message must be a string")
    message = message[:20_000].casefold()
    tokens = _TOKEN.findall(message)
    unique_ratio = len(set(tokens)) / max(1, len(tokens))
    severity = str(event.get("severity", "low")).casefold()
    severity_value = {
        "informational": 0.0,
        "info": 0.0,
        "low": 0.25,
        "medium": 0.5,
        "high": 0.75,
        "critical": 1.0,
    }.get(severity, 0.0)
    hour_angle = 2.0 * math.pi * (observed.hour * 60 + observed.minute) / 1440
    weekday_angle = 2.0 * math.pi * observed.weekday() / 7
    markers = [float(marker in message) for marker in _SUSPICIOUS_MARKERS]

    vector = [
        severity_value,
        math.log1p(len(message)),
        math.log1p(len(tokens)),
        unique_ratio,
        _entropy(message),
        math.sin(hour_angle),
        math.cos(hour_angle),
        math.sin(weekday_angle),
        math.cos(weekday_angle),
        *markers,
        *_bucket(event.get("event_type"), namespace="event-type"),
        *_bucket(event.get("source"), namespace="source"),
    ]
    if not all(math.isfinite(value) for value in vector):
        raise ValueError("event produced a non-finite ML feature")
    return vector


class ShiatoAliAnomalyModel:
    """Explicitly baseline-trained IsolationForest for event anomaly scoring."""

    def __init__(self, *, random_state: int = 313, n_estimators: int = _ESTIMATORS):
        if not isinstance(random_state, int):
            raise ValueError("random_state must be an integer")
        if not isinstance(n_estimators, int) or not 50 <= n_estimators <= 1_000:
            raise ValueError("n_estimators must be between 50 and 1000")
        self.random_state = random_state
        self.n_estimators = n_estimators
        self._model = None
        self._baseline_scores: list[float] = []
        self._baseline_event_ids: set[str] = set()

    @property
    def is_trained(self) -> bool:
        return self._model is not None

    def fit(self, baseline_events: list[dict[str, Any]]) -> dict[str, Any]:
        if not isinstance(baseline_events, list):
            raise ValueError("baseline_events must be a list")
        if not MINIMUM_BASELINE_EVENTS <= len(baseline_events) <= MAXIMUM_BASELINE_EVENTS:
            raise ValueError(
                f"baseline must contain {MINIMUM_BASELINE_EVENTS} to "
                f"{MAXIMUM_BASELINE_EVENTS} analyst-selected events"
            )

        event_ids: list[str] = []
        for event in baseline_events:
            event_id = event.get("event_id")
            if not isinstance(event_id, str) or not event_id.strip():
                raise ValueError("every baseline event must have an event_id")
            event_ids.append(event_id)
        if len(set(event_ids)) != len(event_ids):
            raise ValueError("baseline event IDs must be unique")

        try:
            from sklearn.ensemble import IsolationForest
        except ImportError as exc:
            raise RuntimeError(
                "Install the Shadow313 NEXUS ML extra: pip install -e '.[ml]'"
            ) from exc

        matrix = [event_features(event) for event in baseline_events]
        model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination="auto",
            max_samples=min(256, len(matrix)),
            random_state=self.random_state,
            n_jobs=1,
        )
        model.fit(matrix)
        self._model = model
        self._baseline_scores = [float(score) for score in model.decision_function(matrix)]
        self._baseline_event_ids = set(event_ids)

        return {
            "model": MODEL_NAME,
            "model_version": MODEL_VERSION,
            "feature_schema": FEATURE_SCHEMA,
            "training_events": len(matrix),
            "estimators": self.n_estimators,
            "random_state": self.random_state,
            "baseline_selection": "analyst_selected",
            "score_semantics": "empirical baseline-tail rank; not a probability",
        }

    def score(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        if self._model is None:
            raise RuntimeError("model must be trained before scoring")
        if not isinstance(events, list):
            raise ValueError("events must be a list")
        if len(events) > MAXIMUM_BASELINE_EVENTS:
            raise ValueError("scoring batch exceeds the event limit")

        results: list[dict[str, Any]] = []
        for event in events:
            event_id = event.get("event_id")
            if not isinstance(event_id, str) or not event_id.strip():
                raise ValueError("every scored event must have an event_id")
            if event_id in self._baseline_event_ids:
                raise ValueError("baseline events cannot also be scored as incident events")

            features = event_features(event)
            raw_score = float(self._model.decision_function([features])[0])
            prediction = int(self._model.predict([features])[0])
            tail_rank = (
                100.0
                * sum(baseline_score >= raw_score for baseline_score in self._baseline_scores)
                / len(self._baseline_scores)
            )
            results.append(
                {
                    "event_id": event_id,
                    "is_anomaly": prediction == -1,
                    "anomaly_tail_rank": round(tail_rank, 2),
                    "raw_decision_score": round(raw_score, 6),
                    "score_semantics": (
                        "empirical baseline-tail rank; not a probability or risk score"
                    ),
                }
            )

        results.sort(
            key=lambda item: (
                not item["is_anomaly"],
                -item["anomaly_tail_rank"],
                item["event_id"],
            )
        )
        return {
            "model": MODEL_NAME,
            "model_version": MODEL_VERSION,
            "feature_schema": FEATURE_SCHEMA,
            "status": "scored",
            "baseline_events": len(self._baseline_scores),
            "scored_events": len(results),
            "anomalies_detected": sum(item["is_anomaly"] for item in results),
            "results": results,
            "limitations": [
                "IsolationForest is unsupervised and depends on baseline quality.",
                "Analyst-selected baseline events are not independently verified as benign.",
                "An anomaly is not proof of malicious activity or initial compromise.",
                "The model is fitted for this request and is not persisted across restarts.",
            ],
        }
