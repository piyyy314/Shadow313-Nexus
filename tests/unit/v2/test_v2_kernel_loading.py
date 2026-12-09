"""Regression tests for complete Shadow313 V2 kernel loading."""

from shadow313.core.kernel import Kernel
from shadow313.v4.health.health_check import SystemHealthChecker

# Expected modules registered by the V2 compatibility layer.
EXPECTED_V2_MODULES = {
    "rag",
    "agent",
    "epss",
    "kev",
    "attack_map",
    "ml_anomaly",
    "ja3",
    "dns_covert",
    "campaign",
    "graph",
    "dashboard",
    "report",
    "plugin_sign",
    "threat_intel",
    "sandbox",
    "cloud",
    "crypto_agility",
}


def test_all_17_v2_modules_load():
    kernel = Kernel(output_fmt="plain")

    missing = EXPECTED_V2_MODULES - set(kernel._modules)

    assert not missing, (
        f"Expected all 17 V2 modules to load; missing: {sorted(missing)}"
    )


def test_v2_modules_have_no_kernel_load_errors():
    kernel = Kernel(output_fmt="plain")

    errors = [
        error
        for error in kernel.load_errors
        if error.get("module") in EXPECTED_V2_MODULES
    ]

    assert not errors, f"V2 kernel load errors: {errors}"


def test_v2_loaded_module_objects_are_not_none():
    kernel = Kernel(output_fmt="plain")

    for name in EXPECTED_V2_MODULES:
        assert kernel.get_module(name) is not None, (
            f"V2 module {name!r} was registered but returned None"
        )


def test_health_checker_reports_17_of_17_v2_modules():
    kernel = Kernel(output_fmt="plain")
    checker = SystemHealthChecker(kernel)

    result = checker._check_v2_modules()

    assert result.status == "OK"
    assert result.message == "17/17 V2 modules loaded"
    assert result.value["loaded"] == 17
    assert result.value["missing"] == []
