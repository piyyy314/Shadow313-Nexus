"""Shadow313 NEXUS — 12-Layer Supply-Chain Security & Pre-CVE Detection Suite."""
from __future__ import annotations

from .check_namespace_confusion import SHADOW313_INTERNAL_PREFIXES, check_internal_prefix_on_pypi
from .cve_gate import evaluate_gate
from .dns_monitor import DNSMonitor, HighFrequencyUDPMonitor, RPZManager, analyze_dns_subdomain_entropy
from .gist_monitor import ACCEPTED_RESIDUAL_RISKS, analyze_pypi_release_metadata
from .runtime_monitor import DOH_RESOLVER_IPS, MonitorConfig, RuntimeMonitor
from .scan_confusables import check_ast_confusables, check_skeleton_collisions, skeleton
from .scan_source_entropy import scan_text_for_invisible_unicode
from .slsa_verifier import check_pep740_attestation, check_sdist_wheel_time_delta, verify_wheel_hash_against_lock

__all__ = [
    "ACCEPTED_RESIDUAL_RISKS",
    "DNSMonitor",
    "DOH_RESOLVER_IPS",
    "HighFrequencyUDPMonitor",
    "MonitorConfig",
    "RPZManager",
    "RuntimeMonitor",
    "SHADOW313_INTERNAL_PREFIXES",
    "analyze_dns_subdomain_entropy",
    "analyze_pypi_release_metadata",
    "check_ast_confusables",
    "check_internal_prefix_on_pypi",
    "check_pep740_attestation",
    "check_sdist_wheel_time_delta",
    "check_skeleton_collisions",
    "evaluate_gate",
    "scan_text_for_invisible_unicode",
    "skeleton",
    "verify_wheel_hash_against_lock",
]
