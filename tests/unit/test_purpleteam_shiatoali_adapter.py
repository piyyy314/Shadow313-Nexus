from shadow313.tools.purpleteam.shiatoali_adapter import ShiatoAliDetectionQuery
from shadow313.v4.shiatoali.service import EventInput, ShiatoAliStore


def test_detection_query_uses_persisted_alerts_for_exact_event_and_host(tmp_path):
    store = ShiatoAliStore(tmp_path / "shiatoali.sqlite3")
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
    assert result["event_sources"] == ["endpoint-edr"]
    assert result["detection_latency_seconds"] >= 0


def test_detection_query_does_not_match_other_hosts_or_unknown_events(tmp_path):
    store = ShiatoAliStore(tmp_path / "shiatoali.sqlite3")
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

    assert query(["edr-event-002"], "other-host")["detected_techniques"] == []
    assert query(["missing-event"], "lab-host-01")["alert_ids"] == []
