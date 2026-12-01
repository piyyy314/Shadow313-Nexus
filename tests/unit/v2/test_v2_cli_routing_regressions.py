"""Regression tests for V2 CLI-style adapter arguments."""

from unittest.mock import Mock

import pytest

from shadow313.v2.agent.agent import AgentModule, ApprovalPolicy
from shadow313.v2.network_upgrades.ml_anomaly import MLAnomalyDetector
from shadow313.v2.plugin_signing.plugin_signer import PluginSignerModule
from shadow313.v2.vuln_upgrades.epss_kev import EPSSModule, KEVModule


def test_agent_cli_plan_runs_without_forwarding_routing_flags():
    module = AgentModule.__new__(AgentModule)
    module.executor = Mock()
    result = module.run(
        plan="quick_vuln", target="example.org", approval="auto",
        suggest_plan=False, list_runs=False,
    )
    module.executor.create_plan.assert_called_once_with(
        target="example.org", template="quick_vuln", extra_params=None
    )
    module.executor.run.assert_called_once_with(module.executor.create_plan.return_value)
    assert module.executor.policy == ApprovalPolicy.AUTO
    assert result is module.executor.run.return_value


def test_agent_cli_rejects_invalid_policy():
    module = AgentModule.__new__(AgentModule)
    module.executor = Mock()
    with pytest.raises(ValueError):
        module.run(plan="quick_vuln", target="example.org", approval="invalid")


@pytest.mark.parametrize("operation", ["sign", "verify", "verify_all"])
def test_plugin_sign_cli_routes(operation, tmp_path):
    module = PluginSignerModule.__new__(PluginSignerModule)
    module.signer = Mock()
    value = True if operation == "verify_all" else str(tmp_path / "plugin")
    result = module.run(**{operation: value})
    method = getattr(module.signer, operation)
    method.assert_called_once_with(*(() if operation == "verify_all" else (value,)))
    assert result is method.return_value


@pytest.mark.parametrize(
    ("module_type", "flag"), [(EPSSModule, "update"), (KEVModule, "sync")]
)
def test_feed_refresh_is_not_misreported_as_stats(module_type, flag):
    module = module_type.__new__(module_type)
    module.scorer = Mock()
    with pytest.raises(NotImplementedError, match="not supported"):
        module.run(**{flag: True})
    module.scorer.get_stats.assert_not_called()


def test_empty_anomaly_prediction_does_not_fit(tmp_path):
    detector = MLAnomalyDetector(model_dir=str(tmp_path))
    detector._fitted = False
    assert detector.predict([]) == []
    assert detector.detect_anomalies([]) == []
    assert detector._fitted is False
