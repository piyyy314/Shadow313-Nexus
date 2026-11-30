"""Regression tests for nightly scanner reliability and Docker Buildx configuration."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_nightly_security_scanners_fail_closed_and_preserve_diagnostics():
    workflow = (ROOT / ".github" / "workflows" / "security-scan.yml").read_text(
        encoding="utf-8"
    )
    assert "safety==3.8.1" in workflow
    assert workflow.count('"shadow313_sdk/**"') == 2
    assert workflow.count('"shadow313_platform/**"') == 2
    assert "Safety report unavailable or invalid" in workflow
    assert "Enforce dependency and SAST results" in workflow
    assert "SAFETY_OUTCOME" in workflow
    assert "docker build --target production -t shadow313-scan:nightly . || true" not in workflow
    assert "Run Trivy container scan (single-source JSON)" in workflow
    assert "Convert Trivy JSON to SARIF" in workflow
    assert "trivy-container.json" in workflow
    assert "checkov -f Dockerfile" in workflow
    assert "--framework dockerfile" in workflow
    assert 'scanners: "vuln,secret"' in workflow
    assert 'result.get("Secrets", [])' in workflow
    assert 'report.get("errors")' in workflow
    assert "github.event.pull_request.head.repo.full_name == github.repository" in workflow
    assert "checkov -f docker-compose.yml --framework yaml" in workflow


def test_docker_buildx_uses_supported_no_cache_filters_input():
    workflow = (ROOT / ".github" / "workflows" / "shadow313-ci.yml").read_text(
        encoding="utf-8"
    )
    assert "no-cache-filters:" in workflow
    assert "production-base,production" in workflow
    assert "no-cache-filter:" not in workflow


def test_pr_checks_include_independent_semgrep_sast_fallback():
    workflow = (ROOT / ".github" / "workflows" / "pr-checks.yml").read_text(
        encoding="utf-8"
    )
    sast_job = workflow.split("  sast:", 1)[1].split("  semgrep:", 1)[0]
    semgrep_job = workflow.split("  semgrep:", 1)[1].split("  secret-scan:", 1)[0]
    assert "Install Bandit" in sast_job
    assert "Install Semgrep OSS" not in sast_job
    assert "Install Semgrep OSS" in semgrep_job
    assert "semgrep==1.186.0" in semgrep_job
    assert "semgrep scan" in semgrep_job
    assert "--config p/python" in semgrep_job
    assert "--config p/javascript" in semgrep_job
    assert "--config p/security-audit" in semgrep_job
    assert "python scripts/security/semgrep_gate.py semgrep-report.json" in semgrep_job
    assert "Upload Semgrep report" in semgrep_job
    assert "SEMGREP_APP_TOKEN" not in workflow


def test_semgrep_gate_blocks_native_and_numeric_high_severity(tmp_path):
    gate = ROOT / "scripts" / "security" / "semgrep_gate.py"

    def run(finding):
        report = tmp_path / "report.json"
        report.write_text(json.dumps({"errors": [], "results": [finding]}), encoding="utf-8")
        return subprocess.run([sys.executable, str(gate), str(report)], capture_output=True)

    for severity in ("ERROR", "HIGH", "CRITICAL"):
        result = run({"extra": {"severity": severity, "metadata": {}}})
        assert result.returncode == 1

    below = run({"extra": {"severity": "WARNING", "metadata": {"security-severity": "6.9"}}})
    assert below.returncode == 0
    threshold = run({"extra": {"severity": "WARNING", "metadata": {"security-severity": "7.0"}}})
    assert threshold.returncode == 1


def test_semgrep_gate_fails_closed_for_scan_errors_missing_or_invalid_report(tmp_path):
    gate = ROOT / "scripts" / "security" / "semgrep_gate.py"
    missing = subprocess.run(
        [sys.executable, str(gate), str(tmp_path / "missing.json")],
        capture_output=True,
    )
    assert missing.returncode == 1

    report = tmp_path / "report.json"
    report.write_text("{invalid", encoding="utf-8")
    invalid = subprocess.run([sys.executable, str(gate), str(report)], capture_output=True)
    assert invalid.returncode == 1

    report.write_text(json.dumps({"errors": [{"message": "scan failed"}], "results": []}), encoding="utf-8")
    scan_error = subprocess.run([sys.executable, str(gate), str(report)], capture_output=True)
    assert scan_error.returncode == 1
    assert "\\n  semgrep:\\n" in workflow
    bandit_job = workflow.split("  sast:", 1)[1].split("  semgrep:", 1)[0]
    semgrep_job = workflow.split("  semgrep:", 1)[1].split(
        "  # ── Secret Scan", 1
    )[0]
    assert "Install Semgrep OSS" not in bandit_job
    assert "Run Semgrep OSS SAST scan" not in bandit_job
    assert "Install Semgrep OSS" in semgrep_job
    assert "Run Semgrep OSS SAST scan" in semgrep_job
