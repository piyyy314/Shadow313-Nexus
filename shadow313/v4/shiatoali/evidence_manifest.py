"""Build a privacy-preserving, tamper-evident manifest for case evidence."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any


def _canonical_digest(value: Any) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _projection(record: Mapping[str, Any], fields: Sequence[str]) -> dict[str, Any]:
    """Select metadata only; never include raw event messages or payloads."""
    return {field: record.get(field) for field in fields if field in record}


def build_evidence_manifest(
    case: Mapping[str, Any],
    events: Sequence[Mapping[str, Any]],
    alerts: Sequence[Mapping[str, Any]],
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Return stable hashes and safe metadata for evidence explicitly linked to a case.

    Raw event messages, command lines, credentials, and arbitrary payload fields
    are deliberately excluded from both the manifest and its public projection.
    """
    case_id = str(case.get("case_id", ""))
    if not case_id:
        raise ValueError("case.case_id is required")

    event_fields = ("event_id", "timestamp", "host", "event_type", "severity")
    alert_fields = ("alert_id", "event_id", "rule_id", "severity", "title", "created_at")
    event_entries = [
        {
            "metadata": _projection(event, event_fields),
            "sha256": _canonical_digest(_projection(event, event_fields)),
        }
        for event in events
    ]
    alert_entries = [
        {
            "metadata": _projection(alert, alert_fields),
            "sha256": _canonical_digest(_projection(alert, alert_fields)),
        }
        for alert in alerts
    ]
    timestamp = generated_at or datetime.now(UTC).isoformat()
    manifest: dict[str, Any] = {
        "schema": "shadow313.shiatoali.evidence-manifest.v1",
        "case_id": case_id,
        "generated_at": timestamp,
        "event_count": len(event_entries),
        "alert_count": len(alert_entries),
        "events": event_entries,
        "alerts": alert_entries,
    }
    manifest["manifest_sha256"] = _canonical_digest(manifest)
    return manifest
