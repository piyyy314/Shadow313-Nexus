"""Regression tests for Aegis defensive action failure semantics."""

import json

import pytest

from shadow313.v4.aegis.aegis import AegisIncident, CADLResponder, ThreatEvent


def make_incident(source_ip="192.0.2.10"):
    event = ThreatEvent(
        event_id="event-1",
        timestamp="2026-12-09T00:00:00Z",
        source_ip=source_ip,
        event_type="brute_force",
        severity="HIGH",
        score=75.0,
    )
    return AegisIncident(
        incident_id="incident-1",
        title="Aegis failure-path test",
        events=[event],
        cadl_level=0,
    )


def test_corrupt_block_file_is_preserved_and_not_treated_as_empty(monkeypatch, tmp_path):
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    block_file = tmp_path / ".shadow313" / "aegis_blocks.json"
    block_file.parent.mkdir(parents=True)
    original = "{not-json"
    block_file.write_text(original, encoding="utf-8")
    responder = CADLResponder()

    with pytest.raises(RuntimeError, match="unreadable"):
        responder._l3_contain(make_incident())

    assert block_file.read_text(encoding="utf-8") == original
    assert responder.get_blocked_ips() == []


def test_block_decisions_are_persisted_but_not_claimed_as_enforced(monkeypatch, tmp_path):
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    block_file = tmp_path / ".shadow313" / "aegis_blocks.json"
    block_file.parent.mkdir(parents=True)
    block_file.write_text(
        json.dumps([{"ip": "198.51.100.20", "incident": "previous"}]),
        encoding="utf-8",
    )
    responder = CADLResponder()

    message = responder._l3_contain(make_incident())

    assert "firewall enforcement is not configured" in message
    assert "Blocked" not in message
    assert responder.get_blocked_ips() == ["192.0.2.10", "198.51.100.20"]
    records = json.loads(block_file.read_text(encoding="utf-8"))
    assert {record["ip"] for record in records} == {
        "192.0.2.10",
        "198.51.100.20",
    }


def test_invalid_source_ip_is_rejected_without_mutating_state(monkeypatch, tmp_path):
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    responder = CADLResponder()

    with pytest.raises(ValueError, match="invalid source IP"):
        responder._l3_contain(make_incident("not-an-ip"))

    assert responder.get_blocked_ips() == []
    assert not (tmp_path / ".shadow313" / "aegis_blocks.json").exists()


def test_callback_failure_is_returned_in_response(monkeypatch):
    responder = CADLResponder()
    responder._l1_monitor = lambda _incident: "L1: test log recorded"

    def failing_callback(_incident):
        raise PermissionError("callback denied")

    responder.register_callback(1, failing_callback)
    result = responder.respond(make_incident(), 1)

    assert result["status"] == "partial"
    assert result["callback_results"] == [
        {
            "callback": "failing_callback",
            "status": "failed",
            "error_type": "PermissionError",
        }
    ]
    assert result["target_met"] is False


def test_action_failure_is_not_reported_as_success():
    responder = CADLResponder()

    def fail_monitor(_incident):
        raise OSError("disk unavailable")

    responder._l1_monitor = fail_monitor
    result = responder.respond(make_incident(), 1)

    assert result["status"] == "failed"
    assert result["action_results"][0]["status"] == "failed"
    assert result["action_results"][0]["error_type"] == "OSError"
    assert result["target_met"] is False


def test_non_enforced_containment_does_not_advance_cadl_level(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    responder = CADLResponder()
    responder._l1_monitor = lambda _incident: "L1: test log recorded"
    incident = make_incident()

    result = responder.respond(incident, 3)

    assert result["status"] == "partial"
    assert result["action_results"][2]["status"] == "decision_recorded"
    assert "firewall enforcement is not configured" in result["actions_taken"][2]
    assert incident.cadl_level == 0
