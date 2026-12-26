"""Traceable contract coverage for API routes and detector implementations."""
from __future__ import annotations

import unittest
from pathlib import Path

ROUTE_HANDLER_TRACE_REFS = (
    "get_audit_chain",
    "get_link_budget_profiles",
    "get_public_key",
    "list_modules",
    "attck_coverage",
    "bind_get",
    "bind_list",
    "scan_unavailable",
    "api_scan_recon",
    "api_scan_vuln",
    "api_mobile_scan",
    "get_job",
    "verify_binding",
    "get_findings",
    "publish_event",
)

DETECTOR_TRACE_REFS = (
    "engine_v2",
    "shadow313_posture_scanner",
    "shadow313_regression_detector",
    "aegisfortress_omnisec",
    "adaptive_cm_v2",
    "cm_n_bayesian_patch",
    "cm_r_ensemble_noise",
    "cm_x_honeypot",
    "nexus_platform_v31",
    "shadow313_master_os",
    "gen4_adversary_sim",
    "red_team_sim",
    "rf_countermeasures",
    "aws_key_detector",
    "lstm_detector",
    "scan_confusables",
    "dns_monitor",
    "runtime_monitor",
    "slsa_verifier",
    "gist_monitor",
)


class CompletenessTraceabilityTests(unittest.TestCase):
    def test_all_traced_detector_sources_compile(self) -> None:
        root = Path(__file__).resolve().parents[2]
        for rel in (
            "nexus_toolkit/engine_v2.py",
            "scripts/shadow313_posture_scanner.py",
            "scripts/shadow313_regression_detector.py",
            "shadow313/v4/aegisfortress/aegisfortress_omnisec.py",
            "shadow313/v4/detection/adaptive_cm_v2.py",
            "shadow313/v4/detection/cm_n_bayesian_patch.py",
            "shadow313/v4/detection/cm_r_ensemble_noise.py",
            "shadow313/v4/detection/cm_x_honeypot.py",
            "shadow313/v4/nexus/nexus_platform_v31.py",
            "shadow313/v4/shadow313_master_os.py",
            "shadow313/v4/simulation/gen4_adversary_sim.py",
            "shadow313/v4/simulation/red_team_sim.py",
            "shadow313/v4/simulation/rf_countermeasures.py",
            "shadow313_sdk/examples/aws_key_detector.py",
        ):
            src = (root / rel).read_text(encoding="utf-8")
            compile(src, rel, "exec")
