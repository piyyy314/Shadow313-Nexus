"""Defensive telemetry query adapter backed by persisted ShiatoAli alerts."""

from __future__ import annotations

import time
from typing import Any

from shadow313.v4.shiatoali.service import ShiatoAliStore


class ShiatoAliEvidenceStore(ShiatoAliStore):
    """Narrow query extension for evidence-linked alert correlation."""

    def list_events_for_ids(
        self, event_ids: list[str], host: str
    ) -> list[dict[str, Any]]:
        if (
            not isinstance(event_ids, list)
            or not event_ids
            or len(event_ids) > 100
            or not all(
                isinstance(item, str) and item and item == item.strip()
                for item in event_ids
            )
            or len(set(event_ids)) != len(event_ids)
        ):
            raise ValueError("event_ids must be 1-100 unique non-empty strings")
        if not isinstance(host, str) or not host or host != host.strip():
            raise ValueError("host must be a non-empty exact host identifier")

        rows = []
        with self._session() as db:
            for event_id in event_ids:
                row = db.execute(
                    """SELECT event_id, host, source
                    FROM shiatoali_events
                    WHERE event_id = ? AND host = ?""",
                    (event_id, host),
                ).fetchone()
                if row is not None:
                    rows.append(dict(row))
        return rows

    def list_alerts_for_events(
        self, event_ids: list[str], host: str
    ) -> list[dict[str, Any]]:
        if (
            not isinstance(event_ids, list)
            or not event_ids
            or len(event_ids) > 100
            or not all(
                isinstance(item, str) and item and item == item.strip()
                for item in event_ids
            )
            or len(set(event_ids)) != len(event_ids)
        ):
            raise ValueError("event_ids must be 1-100 unique non-empty strings")
        if not isinstance(host, str) or not host or host != host.strip():
            raise ValueError("host must be a non-empty exact host identifier")

        alerts = []
        with self._session() as db:
            for event_id in event_ids:
                rows = db.execute(
                    """SELECT alerts.*, events.host
                    FROM shiatoali_alerts AS alerts
                    JOIN shiatoali_events AS events ON events.event_id = alerts.event_id
                    WHERE alerts.event_id = ? AND events.host = ?
                    ORDER BY alerts.created_at ASC, alerts.alert_id ASC""",
                    (event_id, host),
                ).fetchall()
                alerts.extend(dict(row) for row in rows)
        return alerts


class ShiatoAliDetectionQuery:
    """Validate detections against alerts linked to exact ingested event IDs.

    The executor must return ShiatoAli event IDs as its evidence IDs, and the
    host value must exactly match the event's stored host field. Source labels
    are ingestion metadata, not independent source attestation. No alert is
    inferred from test completion or from a technique name alone.
    """

    def __init__(self, store: ShiatoAliEvidenceStore) -> None:
        required = ("list_events_for_ids", "list_alerts_for_events")
        if not all(callable(getattr(store, name, None)) for name in required):
            raise TypeError("store must provide event and alert evidence queries")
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
