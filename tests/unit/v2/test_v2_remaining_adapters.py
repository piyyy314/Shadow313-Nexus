"""Contract tests for the six remaining V2 kernel adapters."""

import pytest

from shadow313.core.kernel import Kernel
from shadow313.v2.graph.intel_graph import IntelligenceGraph
from shadow313.v2.network_upgrades.ml_anomaly import MLAnomalyDetector
from shadow313.v2.plugin_signing.plugin_signer import PluginSigner
from shadow313.v2.threat_intel.threat_intel import ThreatIntelManager
from shadow313.v2.vuln_upgrades.epss_kev import EPSSKEVScorer


REMAINING_V2_MODULES = {
    "epss",
    "kev",
    "ml_anomaly",
    "graph",
    "plugin_sign",
    "threat_intel",
}


@pytest.fixture(scope="module")
def kernel():
    """Create one kernel instance for the adapter contract tests."""
    return Kernel(output_fmt="plain")


@pytest.mark.parametrize("module_name", sorted(REMAINING_V2_MODULES))
def test_remaining_adapter_loads_into_kernel(kernel, module_name):
    module = kernel.get_module(module_name)

    assert module is not None, f"{module_name!r} did not load"
    assert module.kernel is kernel


@pytest.mark.parametrize("module_name", sorted(REMAINING_V2_MODULES))
def test_remaining_adapter_registers_namespace(kernel, module_name):
    assert module_name in kernel.registered_commands()
    assert callable(kernel._registry[module_name])


def test_epss_adapter_exposes_scorer(kernel):
    module = kernel.get_module("epss")

    assert module is not None
    assert hasattr(module, "scorer")
    assert isinstance(module.scorer, EPSSKEVScorer)


def test_kev_adapter_exposes_scorer(kernel):
    module = kernel.get_module("kev")

    assert module is not None
    assert hasattr(module, "scorer")
    assert isinstance(module.scorer, EPSSKEVScorer)


def test_ml_anomaly_adapter_exposes_detector(kernel):
    module = kernel.get_module("ml_anomaly")

    assert module is not None
    assert hasattr(module, "detector")
    assert isinstance(module.detector, MLAnomalyDetector)


def test_graph_adapter_exposes_graph_engine(kernel):
    module = kernel.get_module("graph")

    assert module is not None
    assert hasattr(module, "graph")
    assert isinstance(module.graph, IntelligenceGraph)


def test_plugin_sign_adapter_exposes_signer(kernel):
    module = kernel.get_module("plugin_sign")

    assert module is not None
    assert hasattr(module, "signer")
    assert isinstance(module.signer, PluginSigner)


def test_threat_intel_adapter_exposes_manager(kernel):
    module = kernel.get_module("threat_intel")

    assert module is not None
    assert hasattr(module, "manager")
    assert isinstance(module.manager, ThreatIntelManager)


def test_remaining_adapters_have_no_loader_errors(kernel):
    errors = {
        item["module"]: item
        for item in kernel.load_errors
        if item.get("module") in REMAINING_V2_MODULES
    }

    assert errors == {}