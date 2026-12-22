"""Defensive telemetry query adapter backed by persisted ShiatoAli alerts."""

from __future__ import annotations

import time
from typing import Any

from shadow313.v4.shiatoali.service import ShiatoAliStore


class ShiatoAliDetectionQuery:
    """Validate detections against alerts linked to exact ingested event IDs.

    The executor must return ShiatoAli event IDs as its evidence IDs, and the
    host value must exactly match the event's stored host field. Source labels
    are ingestion metadata, not independent source attestation. No alert is
    inferred from test completion or from a technique name alone.
    """

    def __init__(self, store: ShiatoAliStore) -> None:
        if not callable(getattr(store, "list_alerts_for_events", None)):
            raise TypeError("store must provide list_alerts_for_events")
        self.store = store

    def __call__(self, evidence_ids: list[str], target: str) -> dict[str, Any]:
        started = time.perf_counter()
        events = self.store.list_events_for_ids(evidence_ids, host=target)
        if len(events) != len(evidence_ids):
            raise ValueError(
                "one or more evidence events are missing or outside the exact target host"
            )
        alerts = self.store.list_alerts_for_events(evidence_ids, host=target)
        techniques = sorted(
            {
                alert["technique"]
                for alert in alerts
                if isinstance(alert.get("technique"), str) and alert["technique"]
            }
        )
        alert_ids = sorted(
            {
                alert["alert_id"]
                for alert in alerts
                if isinstance(alert.get("alert_id"), str) and alert["alert_id"]
            }
        )
        event_source_labels = sorted(
            {
                event["source"]
                for event in events
                if isinstance(event.get("source"), str) and event["source"]
            }
        )
        return {
            "detected_techniques": techniques,
            "alert_ids": alert_ids,
            "event_source_labels": event_source_labels,
            "detection_latency_seconds": max(0.0, time.perf_counter() - started),
            "source": "shiatoali_persisted_alerts",
        }
