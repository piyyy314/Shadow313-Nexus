"""Deterministic, privacy-preserving evidence manifests for ShiatoAli case exports."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any


def _text(value: Any, limit: int = 512) -> str:
    return str(value or "")[:limit]


def build_evidence_manifest(
    case: dict[str, Any],
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build a stable manifest without copying raw event messages or payloads."""
    safe_events = []
    for event in sorted(events, key=lambda item: _text(item.get("event_id"))):
        message = _text(event.get("message"), 20_000)
        safe_events.append(
            {
                "event_id": _text(event.get("event_id"), 128),
                "timestamp": _text(event.get("timestamp"), 64),
                "host": _text(event.get("host"), 255),
                "event_type": _text(event.get("event_type"), 100),
                "severity": _text(event.get("severity"), 32),
                "message_sha256": hashlib.sha256(message.encode("utf-8")).hexdigest(),
            }
        )

    safe_alerts = []
    for alert in sorted(alerts, key=lambda item: _text(item.get("alert_id"))):
        safe_alerts.append(
            {
                "alert_id": _text(alert.get("alert_id"), 128),
                "event_id": _text(alert.get("event_id"), 128),
                "rule_id": _text(alert.get("rule_id"), 128),
                "severity": _text(alert.get("severity"), 32),
                "title": _text(alert.get("title"), 512),
            }
        )

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "case_id": _text(case.get("case_id"), 128),
        "generated_at": generated_at
        or datetime.now(UTC).isoformat(timespec="seconds"),
        "events": safe_events,
        "alerts": safe_alerts,
    }
    canonical = json.dumps(
        manifest,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    manifest["manifest_sha256"] = hashlib.sha256(canonical).hexdigest()
    return manifest
