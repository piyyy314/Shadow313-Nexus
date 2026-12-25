from __future__ import annotations

from nexus_toolkit.soar.actions import SOARActions


def test_default_action_is_simulated_and_does_not_claim_success():
    actions = SOARActions()

    result = actions.block_ip("192.0.2.10")

    assert result["status"] == "simulated"
    assert result["dry_run"] is True
    assert "no external operation" in result["reason"]
    assert actions.status()["outcomes"] == {"simulated": 1}


def test_live_action_without_adapter_is_not_configured():
    result = SOARActions(dry_run=False).disable_account("acct-123")

    assert result["status"] == "not_configured"
    assert result["dry_run"] is False


def test_live_action_requires_explicit_adapter_completion():
    actions = SOARActions(
        dry_run=False,
        adapters={"block_ip": lambda params: {"status": "completed", "rule_id": "fw-1"}},
    )

    result = actions.block_ip("192.0.2.10")

    assert result["status"] == "completed"
    assert result["rule_id"] == "fw-1"


def test_adapter_failure_is_not_reported_as_success():
    def fail(_params):
        raise OSError("adapter unavailable")

    result = SOARActions(dry_run=False, adapters={"notify_soc": fail}).notify_soc("test")

    assert result["status"] == "failed"
    assert result["reason"] == "Adapter execution failed: OSError"


def test_adapter_must_explicitly_confirm_completion():
    result = SOARActions(
        dry_run=False,
        adapters={"restore_from_backup": lambda _params: {"message": "request accepted"}},
    ).restore_from_backup("host-1")

    assert result["status"] == "failed"
    assert result["reason"] == "Adapter did not explicitly confirm completion"


def test_action_log_is_returned_as_a_copy():
    actions = SOARActions()
    actions.block_ip("192.0.2.10")

    log = actions.get_log()
    log[0]["status"] = "completed"

    assert actions.get_log()[0]["status"] == "simulated"
