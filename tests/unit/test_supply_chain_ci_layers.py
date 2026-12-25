"""Unit tests for the 12-Layer Supply-Chain CI Suite, Utils, IPC Sandbox & Monotonic Chains."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from shadow313.ci.check_namespace_confusion import check_internal_prefix_on_pypi
from shadow313.ci.cve_gate import evaluate_gate
from shadow313.ci.dns_monitor import RPZManager, analyze_dns_beacon_pattern, analyze_dns_subdomain_entropy, analyze_nxdomain_ratio
from shadow313.ci.gist_monitor import analyze_pypi_release_metadata
from shadow313.ci.runtime_monitor import MonitorConfig, RuntimeMonitor
from shadow313.ci.scan_binary_extensions import scan_binary_bytes
from shadow313.ci.scan_confusables import check_ast_confusables, check_skeleton_collisions, skeleton
from shadow313.ci.scan_source_entropy import scan_text_for_invisible_unicode
from shadow313.ci.slsa_verifier import check_pep740_attestation, check_sdist_wheel_time_delta, verify_wheel_hash_against_lock
from shadow313.ci.supply_chain_audit import audit_package_transitions
from shadow313.modules.plugins.ipc_sandbox import IPCViolation, PluginSandbox, UnicodeIPCValidator
from shadow313.utils import parse_ports, sanitise_filename
from shadow313.v3.incident_response import IncidentResponseEngine, ThreatAlert
from shadow313.v3.lstm_detector import LSTMSequenceDetector
from shadow313.v3.ztas import HypervisorAttestationBridge, SimulatedTPM2, TPMSealedAttestationEngine
from shadow313.v4.core.audit_server import AuditServer


class SupplyChainLayersTests(unittest.TestCase):
    def test_layer8_slsa_and_wheel_hash_drift(self) -> None:
        res = check_pep740_attestation({"name": "unverified-pkg", "attestations": [], "project_urls": {}})
        self.assertFalse(res["pep740_verified"])
        self.assertEqual(len(res["findings"]), 2)

        with tempfile.TemporaryDirectory() as tmp:
            whl = Path(tmp) / "pkg-1.0.0-py3-none-any.whl"
            whl.write_bytes(b"clean-wheel-payload")
            good_hash = hashlib.sha256(b"clean-wheel-payload").hexdigest()
            self.assertTrue(verify_wheel_hash_against_lock(whl, good_hash)["matched"])
            whl.write_bytes(b"tampered-xz-style-payload")
            drift = verify_wheel_hash_against_lock(whl, good_hash)
            self.assertFalse(drift["matched"])
            self.assertEqual(drift["findings"][0]["rule_id"], "SLSA-WHEEL-HASH-DRIFT")

        delta = check_sdist_wheel_time_delta("2026-12-01T00:00:00Z", "2026-12-04T00:00:00Z")
        self.assertTrue(delta["suspicious"])

    def test_layer9_runtime_monitor_doh_detection(self) -> None:
        mon = RuntimeMonitor(MonitorConfig())
        hit = mon.inspect_connection("tcp", "1.1.1.1", 443)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["rule_id"], "SUSPECTED_DOH_EXFILTRATION")
        self.assertIsNone(mon.inspect_connection("tcp", "127.0.0.1", 11434))

    def test_layer10_gist_monitor_90_day_age_and_homoglyph(self) -> None:
        now = datetime(2026, 12, 19, tzinfo=timezone.utc)
        tag_desc = "test" + chr(0xE0041)
        findings = analyze_pypi_release_metadata(
            {"name": "shadow313-helper", "first_release_iso": "2026-12-01T00:00:00Z", "summary": tag_desc},
            now_utc=now,
        )
        rules = {f["rule_id"] for f in findings}
        self.assertIn("PACKAGE_TOO_NEW", rules)
        self.assertIn("PYPI_TAG_BLOCK_IN_DESC", rules)

    def test_layer11_uts39_cyrillic_confusables(self) -> None:
        cyrillic_load = "l" + chr(0x043E) + "ad"
        self.assertEqual(skeleton(cyrillic_load), skeleton("load"))
        cols = check_skeleton_collisions(["load", cyrillic_load])
        self.assertEqual(len(cols), 1)
        self.assertEqual(cols[0]["severity"], "CRITICAL")

        clean_src = '"""Entropy formula: ' + chr(0x03A3) + ' p log p"""\ndef calc(x: int) -> int:\n    return x + 1\n'
        self.assertEqual(check_ast_confusables(clean_src), [])

        bad_src = f"def load(): return 1\ndef {cyrillic_load}(): return 2\n"
        ast_hits = check_ast_confusables(bad_src)
        self.assertTrue(any(h["rule_id"] == "UTS39_SKELETON_COLLISION" for h in ast_hits))

    def test_layer12_dns_c2_entropy_beacon_and_rpz(self) -> None:
        benign = analyze_dns_subdomain_entropy("www.google.com")
        self.assertFalse(benign["suspicious"])
        exfil_label = "4a6f686e446f65536563726574546f6b656e3938373635343332316162636465"
        mal = analyze_dns_subdomain_entropy(f"{exfil_label}.c2-drop.example")
        self.assertTrue(mal["suspicious"])
        self.assertTrue(analyze_dns_beacon_pattern([0.0, 10.0, 20.05, 30.02, 40.01])["beacon_detected"])
        self.assertTrue(analyze_nxdomain_ratio(20, 12)["suspicious"])
        rpz = RPZManager.build_rpz_zone(["lazarus-c2.invalid"])
        self.assertIn("*.lazarus-c2.invalid CNAME .", rpz)

    def test_namespace_confusion_typosquat_binary_and_gate(self) -> None:
        ns_hits = check_internal_prefix_on_pypi(["shadow313-nexus", "shadow313-internal-core"])
        self.assertEqual(len(ns_hits), 1)
        sc_hits = audit_package_transitions([{"name": "reqests", "previous_maintainers": ["alice"], "current_maintainers": ["mallory"]}])
        self.assertEqual({h["rule_id"] for h in sc_hits}, {"NEW_MAINTAINER", "TYPOSQUATTING_CANDIDATE"})
        bin_hits = scan_binary_bytes(b"ELF...\xf3\xa0\x80\x41...ptrace...memfd_create")
        self.assertTrue(any(h["rule_id"] == "BIN_TAG_BLOCK_BYTES" for h in bin_hits))
        uni_hits = scan_text_for_invisible_unicode("access_level = 'user" + chr(0x202E) + "' # admin")
        self.assertEqual(uni_hits[0]["rule_id"], "UNICODE_BIDI_TROJAN")
        gate = evaluate_gate(ns_hits)
        self.assertFalse(gate["passed"])
        self.assertEqual(gate["exit_code"], 1)

    def test_utils_ipc_sandbox_v3_and_monotonic_verify_chain(self) -> None:
        bad_fname = "..%2f..%2f" + chr(0x043E) + "\x00.secret.json"
        self.assertEqual(sanitise_filename(bad_fname), "_.secret.json")
        with self.assertRaises(ValueError):
            parse_ports("443-80")

        validator = UnicodeIPCValidator()
        with self.assertRaises(IPCViolation):
            validator.validate_text("normal" + chr(0x202E) + "hidden")

        with tempfile.TemporaryDirectory() as tmp:
            sb = PluginSandbox(Path(tmp))
            with self.assertRaises(IPCViolation):
                sb.resolve_entrypoint("../../etc/passwd")
            with self.assertRaises(IPCViolation):
                sb.verify_declared_dependencies(["evil-backdoor>=1.0"])

        det = LSTMSequenceDetector()
        hit = det.ingest_event({"token": "lsass_access"}, host="dc-01", anomaly_score=0.91)
        self.assertIsNotNone(hit)
        ir = IncidentResponseEngine().process_alert(ThreatAlert("a1", "credential_head", 0.91, 0.65, "T1003.001", "LSASS", "dc-01", "10.0.0.5", "svc"))
        self.assertIsNotNone(ir)
        tpm_eng = TPMSealedAttestationEngine(SimulatedTPM2())
        tpm_eng.load_and_seal_probe("p1", "sys_execve", b"probe_code")
        self.assertTrue(tpm_eng.verify_probe_integrity("p1", b"probe_code").verified)
        self.assertFalse(tpm_eng.verify_probe_integrity("p1", b"tampered").verified)
        self.assertEqual(HypervisorAttestationBridge().get_composite_score(), 0.0)

        srv = AuditServer()
        e1 = srv.log("auth", "login")
        e2 = srv.log("vuln", "scan")
        self.assertTrue(srv.verify_chain()["valid"])
        e2.timestamp_ns = e1.timestamp_ns - 500
        broken = srv.verify_chain()
        self.assertFalse(broken["valid"])
        self.assertEqual(broken["reason"], "NON_MONOTONIC_TIMESTAMP")
