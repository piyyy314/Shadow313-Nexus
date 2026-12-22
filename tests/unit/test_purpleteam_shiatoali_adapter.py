from shadow313.tools.purpleteam.shiatoali_adapter import (
    ShiatoAliDetectionQuery,
    ShiatoAliEvidenceStore,
)
from shadow313.v4.shiatoali.service import EventInput


def test_detection_query_uses_persisted_alerts_for_exact_event_and_host(tmp_path):
    store = ShiatoAliEvidenceStore(tmp_path / "shiatoali.sqlite3")
    ingested = store.ingest(
        EventInput(
            source="endpoint-edr",
            host="lab-host-01",
            event_type="process_creation",
            message="powershell.exe -EncodedCommand TEST",
            event_id="edr-event-001",
        )
    )
    assert ingested["status"] == "accepted"
    assert len(ingested["alerts_created"]) == 1

    query = ShiatoAliDetectionQuery(store)
    result = query(["edr-event-001"], "lab-host-01")

    assert result["detected_techniques"] == ["T1059.001"]
    assert result["alert_ids"] == [ingested["alerts_created"][0]["alert_id"]]
    assert result["source"] == "shiatoali_persisted_alerts"
    assert result["event_source_labels"] == ["endpoint-edr"]
    assert result["detection_latency_seconds"] >= 0


def test_detection_query_rejects_unknown_or_out_of_scope_events(tmp_path):
    import pytest

    store = ShiatoAliEvidenceStore(tmp_path / "shiatoali.sqlite3")
    store.ingest(
        EventInput(
            source="endpoint-edr",
            host="lab-host-01",
            event_type="process_creation",
            message="powershell.exe -EncodedCommand TEST",
            event_id="edr-event-002",
        )
    )
    query = ShiatoAliDetectionQuery(store)

    with pytest.raises(ValueError, match="missing or outside"):
        query(["edr-event-002"], "other-host")
    with pytest.raises(ValueError, match="missing or outside"):
        query(["missing-event"], "lab-host-01")


def test_detection_query_distinguishes_ingested_events_without_alerts(tmp_path):
    store = ShiatoAliEvidenceStore(tmp_path / "shiatoali.sqlite3")
    store.ingest(
        EventInput(
            source="endpoint-edr",
            host="lab-host-01",
            event_type="process_creation",
            message="not suspicious process",
            event_id="benign-event-001",
        )
    )
    result = ShiatoAliDetectionQuery(store)(["benign-event-001"], "lab-host-01")

    assert result["detected_techniques"] == []
    assert result["alert_ids"] == []
    assert result["event_source_labels"] == ["endpoint-edr"]
