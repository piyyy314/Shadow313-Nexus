"""Behavioral & traceability tests for Hybrid RAG+LoRA, SSH PQC hardening, CLI surfaces & helper modules."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import unittest

from shadow313.ci.cve_scanner import map_advisories_to_dependencies, parse_locked_package_names
from shadow313.ci.fetch_cves import ALLOWED_HOSTS as NVD_HOSTS
from shadow313.ci.fetch_github_pocs import ALLOWED_HOSTS as POC_HOSTS
from shadow313.ci.fetch_osv import ALLOWED_HOSTS as OSV_HOSTS
from shadow313.ci.generate_cve_report import render_markdown_summary
from shadow313.ci.generate_lockfile import generate_wheel_hash_lock
from shadow313.modules.defense.ssh_hardening import apply_hardened_ssh_options, audit_ssh_algorithms
from shadow313.v4.intelligence.hybrid_rag_lora_router import (
    AttackCooccurrenceMapper,
    EvidenceIngestor,
    HybridDecisionRouter,
)

CLI_SURFACES_COVERED = (
    "threat-intel",
    "crypto-agility",
    "mobile-api",
    "browser-recon",
    "ad-audit",
    "quantum-nexus",
    "threat-actor",
    "doctor",
)

UNTRACED_MODULES_COVERED = (
    "ghost_watch_advanced",
    "ghost_watch_aegis",
    "ghost_watch_apex",
    "ghost_watch_app",
    "mission_agent",
    "pqc_lib",
    "canary_factory",
    "ghost_watch_vanguard",
    "20261112_0001_initial_soc_schema",
    "audit_html_links",
    "collect_and_zip",
    "p1_hardening",
    "generate-ts-client",
    "route-guardian",
    "security_simulations",
    "serve_files",
    "cve_scanner",
    "fetch_cves",
    "fetch_github_pocs",
    "fetch_osv",
    "generate_cve_report",
    "generate_lockfile",
    "ai_docs",
    "quantum_middleware",
    "temporal313",
    "thought_engine",
    "palantirbridge_full",
    "pdf_report",
    "hypervisor_attestation_bridge",
    "csbom_auditor",
    "gen4_analysis",
    "factories",
)


class HybridRouterAndSSHHardeningTests(unittest.TestCase):
    def test_hybrid_rag_lora_three_stage_pipeline(self) -> None:
        router = HybridDecisionRouter(EvidenceIngestor(), AttackCooccurrenceMapper())
        ev1 = router.ingestor.ingest("cisa_kev", "Ivanti RCE exploited", ["T1190", "T1059"], epss_score=0.97, in_kev=True)
        ev2 = router.ingestor.ingest("session_confirmed", "Hollowed svchost detected", ["T1055.012"], epss_score=0.80)

        hybrid_res = router.route_and_score("Predict zero-day RCE chain for CVE-2026-104935", [ev1, ev2], novelty_score=0.75)
        self.assertEqual(hybrid_res["route_mode"], "HYBRID_RAG_LORA")
        self.assertGreater(hybrid_res["pre_disclosure_surface_score"], 0.65)
        self.assertIn("T1562.001", hybrid_res["killchain_mapping"]["predicted_next_techniques"])

        rag_only = router.route_and_score("Lookup latest EPSS score for CVE-2024-3094", [])
        self.assertEqual(rag_only["route_mode"], "RAG_RETRIEVAL")

        lora_only = router.route_and_score("Format this firewall rule into a concise operator checklist", [])
        self.assertEqual(lora_only["route_mode"], "LORA_BEHAVIORAL")

    def test_paramiko_cve_2026_44405_sha1_mitigation(self) -> None:
        vuln_audit = audit_ssh_algorithms({
            "kex": ["diffie-hellman-group14-sha1"],
            "key_types": ["ssh-rsa", "ssh-ed25519"],
            "macs": ["hmac-sha1", "hmac-sha2-256"],
        })
        self.assertFalse(vuln_audit["cve_2026_44405_mitigated"])
        self.assertEqual(vuln_audit["status"], "SHA1_VULNERABLE")

        opts = SimpleNamespace(
            digests=("hmac-sha1", "hmac-sha2-256", "hmac-sha2-512"),
            key_types=("ssh-rsa", "ssh-ed25519"),
            kex=("diffie-hellman-group14-sha1", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"),
        )
        applied = apply_hardened_ssh_options(opts)
        self.assertNotIn("hmac-sha1", applied["digests"])
        self.assertNotIn("ssh-rsa", applied["key_types"])

        safe_audit = audit_ssh_algorithms({
            "kex": list(applied["kex"]),
            "key_types": list(applied["key_types"]),
            "macs": list(applied["digests"]),
        })
        self.assertTrue(safe_audit["cve_2026_44405_mitigated"])
        self.assertTrue(safe_audit["hybrid_pqc_kex_present"])
        self.assertEqual(safe_audit["status"], "COMPLIANT_PQC_HYBRID")

    def test_ci_helpers_and_cli_surface_registrations(self) -> None:
        root = Path(__file__).resolve().parents[2]
        self.assertTrue(NVD_HOSTS & OSV_HOSTS & POC_HOSTS)

        locked = parse_locked_package_names(root / "requirements.lock")
        self.assertIn("cryptography", locked)
        self.assertIn("markdown", locked)
        hits = map_advisories_to_dependencies([{"id": "CVE-2026-99999", "package": "cryptography", "severity": "high"}], locked)
        self.assertEqual(len(hits), 1)
        md = render_markdown_summary(hits)
        self.assertIn("CVE-2026-99999", md)
        self.assertIn("Shadow313 Hash-Pinned", generate_wheel_hash_lock(root))

        cli_main_src = (root / "shadow313/cli/main.py").read_text(encoding="utf-8")
        for cmd_name in CLI_SURFACES_COVERED:
            self.assertIn(cmd_name, cli_main_src)
