"""Explainable, evidence-linked root-cause ranking for ShiatoAli cases.

This module ranks candidate initiating observations for analyst review. It does
not infer calibrated probabilities and never treats temporal or entity
correlation as proof of causation.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

MAX_CASE_EVENTS = 1_000
MAX_RELATIONSHIPS = 500
DEFAULT_CORRELATION_WINDOW_HOURS = 24


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError("each event must have an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("event timestamp must be valid ISO-8601") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _event_key(event: dict[str, Any]) -> str:
    value = event.get("event_id")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("each event must have a non-empty event_id")
    return value


def _severity_points(value: Any) -> int:
    return {
        "informational": 0,
        "low": 2,
        "medium": 6,
        "high": 10,
        "critical": 14,
    }.get(str(value or "low").lower(), 0)


def _entity_values(event: dict[str, Any]) -> dict[str, str]:
    values: dict[str, str] = {}
    for field in ("host", "username", "src_ip"):
        value = event.get(field)
        if isinstance(value, str) and value.strip():
            values[field] = value.strip().casefold()
    return values


def _build_relationships(
    events: list[dict[str, Any]],
    parsed_times: dict[str, datetime],
    window: timedelta,
) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        for field, value in _entity_values(event).items():
            groups[(field, value)].append(event)

    relationships: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for (field, value), members in sorted(groups.items()):
        ordered = sorted(
            members,
            key=lambda item: (parsed_times[_event_key(item)], _event_key(item)),
        )
        for previous, current in zip(ordered[:-1], ordered[1:], strict=True):
            previous_id = _event_key(previous)
            current_id = _event_key(current)
            delta = parsed_times[current_id] - parsed_times[previous_id]
            if delta < timedelta(0) or delta > window:
                continue
            identity = (previous_id, current_id, field)
            if identity in seen:
                continue
            seen.add(identity)
            relationships.append(
                {
                    "from_event_id": previous_id,
                    "to_event_id": current_id,
                    "relationship": f"shared_{field}",
                    "shared_entity_type": field,
                    "shared_entity_value": value,
                    "time_delta_seconds": int(delta.total_seconds()),
                    "causal_claim": False,
                    "interpretation": (
                        "Time-ordered entity association; investigate, "
                        "but do not treat as proof of causation."
                    ),
                }
            )
            if len(relationships) >= MAX_RELATIONSHIPS:
                return relationships
    return relationships


def analyze_case_root_cause(
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    *,
    correlation_window_hours: int = DEFAULT_CORRELATION_WINDOW_HOURS,
) -> dict[str, Any]:
    """Return an explainable candidate ranking for one case's linked telemetry."""
    if not isinstance(events, list) or not isinstance(alerts, list):
        raise ValueError("events and alerts must be lists")
    if len(events) > MAX_CASE_EVENTS:
        raise ValueError(f"case exceeds the {MAX_CASE_EVENTS}-event analysis limit")
    if not isinstance(correlation_window_hours, int) or not 1 <= correlation_window_hours <= 168:
        raise ValueError("correlation_window_hours must be between 1 and 168")

    if not events:
        return {
            "status": "insufficient_evidence",
            "assessment": "No linked telemetry is available for this case.",
            "candidate_count": 0,
            "leading_candidate": None,
            "candidates": [],
            "relationships": [],
            "timeline": [],
            "limitations": [
                "No case-linked event evidence was available.",
                "No root cause can be inferred without supporting telemetry.",
            ],
        }

    normalized: list[dict[str, Any]] = []
    parsed_times: dict[str, datetime] = {}
    seen_ids: set[str] = set()
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be an object")
        event_id = _event_key(event)
        if event_id in seen_ids:
            raise ValueError("duplicate event_id in case telemetry")
        seen_ids.add(event_id)
        timestamp = _timestamp(event.get("timestamp"))
        parsed_times[event_id] = timestamp
        normalized.append(event)

    alert_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        alert_event_id = alert.get("event_id")
        if isinstance(alert_event_id, str) and alert_event_id in seen_ids:
            alert_map[alert_event_id].append(alert)

    first_observed = min(parsed_times.values())
    candidates: list[dict[str, Any]] = []
    for event in normalized:
        event_id = _event_key(event)
        event_alerts = alert_map.get(event_id, [])
        reasons: list[str] = []
        components: dict[str, int] = {}

        temporal_points = 15 if parsed_times[event_id] == first_observed else 0
        if temporal_points:
            reasons.append("Earliest observed event in the supplied case telemetry")
        components["temporal_precedence"] = temporal_points

        severity_points = _severity_points(event.get("severity"))
        if severity_points:
            reasons.append(f"Event severity contributes {severity_points} ranking points")
        components["event_severity"] = severity_points

        alert_points = min(20, len(event_alerts) * 10)
        if alert_points:
            reasons.append(f"Linked detection alert(s): {len(event_alerts)}")
        components["linked_alerts"] = alert_points

        technique_ids = sorted(
            {
                str(alert.get("technique"))
                for alert in event_alerts
                if isinstance(alert.get("technique"), str) and alert.get("technique")
            }
        )
        technique_points = min(5, len(technique_ids) * 5)
        if technique_points:
            reasons.append("Linked alert contains ATT&CK technique mapping metadata")
        components["attack_mapping_context"] = technique_points

        score = min(100, sum(components.values()))
        candidates.append(
            {
                "event_id": event_id,
                "host": event.get("host"),
                "event_type": event.get("event_type"),
                "observed_at": parsed_times[event_id].isoformat(),
                "ranking_score": score,
                "score_semantics": "heuristic ranking points; not a probability",
                "score_components": components,
                "reasons": reasons,
                "evidence_ids": [event_id],
                "alert_ids": sorted(
                    {str(alert.get("alert_id")) for alert in event_alerts if alert.get("alert_id")}
                ),
                "attack_techniques": technique_ids,
                "causal_status": "unproven_candidate",
            }
        )

    candidates.sort(
        key=lambda item: (
            -item["ranking_score"],
            item["observed_at"],
            item["event_id"],
        )
    )
    for rank, candidate in enumerate(candidates, start=1):
        candidate["rank"] = rank

    relationships = _build_relationships(
        normalized,
        parsed_times,
        timedelta(hours=correlation_window_hours),
    )
    timeline = [
        {
            "event_id": _event_key(event),
            "observed_at": parsed_times[_event_key(event)].isoformat(),
            "host": event.get("host"),
            "event_type": event.get("event_type"),
            "severity": event.get("severity", "low"),
            "linked_alert_count": len(alert_map.get(_event_key(event), [])),
        }
        for event in sorted(
            normalized,
            key=lambda item: (parsed_times[_event_key(item)], _event_key(item)),
        )
    ]

    enough_independent_observations = len(normalized) >= 2
    leading = candidates[0] if candidates else None
    reviewable = (
        enough_independent_observations and leading is not None and leading["ranking_score"] >= 25
    )
    return {
        "status": "requires_analyst_review" if reviewable else "insufficient_evidence",
        "assessment": (
            "A leading candidate is available for analyst investigation; "
            "the evidence does not establish causation."
            if reviewable
            else "The available telemetry is insufficient to support a root-cause candidate."
        ),
        "candidate_count": len(candidates),
        "leading_candidate": leading if reviewable else None,
        "candidates": candidates[:10],
        "relationships": relationships,
        "timeline": timeline,
        "alternative_hypotheses": [
            (
                "The earliest observed event may be downstream activity; "
                "earlier telemetry may be missing."
            ),
            (
                "The correlated events may share an entity without belonging "
                "to the same attack chain."
            ),
            "The alert may reflect legitimate administration, automation, or a false positive.",
        ],
        "limitations": [
            "Earliest observed does not mean initial compromise.",
            "Entity and time relationships are associations, not causal proof.",
            "The ranking score is heuristic and is not a calibrated probability.",
            "Only events linked to this case are considered.",
            "Analyst review is required before attribution or incident closure.",
        ],
        "analysis_parameters": {
            "event_count": len(normalized),
            "alert_count": sum(len(items) for items in alert_map.values()),
            "correlation_window_hours": correlation_window_hours,
            "maximum_events": MAX_CASE_EVENTS,
            "maximum_relationships": MAX_RELATIONSHIPS,
        },
    }
