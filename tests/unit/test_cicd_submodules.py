"""Behavioral coverage for the CI submodules introduced in PR #86."""

import json
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from xml.etree import ElementTree

import pytest

import shadow313.modules.cicd.cicd_module as cicd_module
from shadow313.modules.cicd.cicd_module import (
    GITHUB_ACTIONS_WORKFLOW as HARDENED_GITHUB_ACTIONS_WORKFLOW,
)
from shadow313.modules.cicd.cicd_module import (
    GITLAB_CI_TEMPLATE as HARDENED_GITLAB_CI_TEMPLATE,
)
from shadow313.modules.cicd.cicd_module import (
    CICDModule,
)
from shadow313.modules.cicd.junit_builder import build_junit_xml
from shadow313.modules.cicd.sarif_builder import SARIFBuilder
from shadow313.modules.cicd.secret_scanner import _shannon_entropy
from shadow313.modules.cicd.strict_secret_scanner import SecretScanner


@pytest.fixture
def cicd():
    return CICDModule(SimpleNamespace(out=Mock(), ai=Mock(), session=Mock()))


@pytest.mark.parametrize(
    ("rule", "content"),
    [
        ("AWS-KEY", "AKIA" + "A" * 16),
        ("AWS-SECRET", "aws_secret_access_key=" + "A" * 40),
        ("GITHUB-TOKEN", "ghp_" + "A" * 36),
        ("GITHUB-TOKEN", "github_pat_" + "A" * 82),
        ("SLACK-TOKEN", "xoxb-" + "A" * 10),
        ("PRIVATE-KEY", "-----BEGIN RSA " + "PRIVATE KEY-----"),
        ("GENERIC-KEY", "api_key=" + "A" * 20),
        ("DB-PASSWORD", "db_password=" + "A" * 8),
        ("GOOGLE-KEY", "AIza" + "A" * 35),
        ("STRIPE-KEY", "sk_live_" + "A" * 24),
        ("JWT", "eyJ" + "A" * 20 + "." + "B" * 20 + "." + "C" * 20),
        ("SENDGRID", "SG." + "A" * 22 + "." + "B" * 43),
        ("HARDCODED-PW", 'password="' + "A" * 8 + '"'),
        ("OTX-KEY", "a" * 64),
    ],
)
def test_secret_patterns_through_file_and_diff_scans(tmp_path, rule, content):
    path = tmp_path / "credentials.txt"
    path.write_text("# heading\n" + content + "\n")
    scanner = SecretScanner()
    for findings, source, line in [
        (scanner.scan_directory(str(tmp_path)), "file_scan", 2),
        (scanner.scan_diff("+++ b/credentials.txt\n+" + content), "git_diff", 2),
    ]:
        hits = [f for f in findings if f["rule_id"] == "SECRET-" + rule]
        assert len(hits) == 1
        assert hits[0]["severity"] == "critical"
        assert hits[0]["source"] == source
        assert hits[0]["line"] == line
        assert hits[0]["file"].endswith("credentials.txt")


def test_diff_ignores_removed_and_context_lines_and_redacts_keys():
    key = "AKIA" + "A" * 16
    diff = f"--- a/config.py\n+++ b/config.py\n-{key}\n {key}\n+token={key}"
    hits = SecretScanner().scan_diff(diff)
    assert len(hits) == 1
    assert hits[0]["file"] == "config.py"
    assert hits[0]["line"] == 5
    assert key not in hits[0]["content"]
    assert "************" in hits[0]["content"]


def test_directory_skips_ignored_files_and_scans_size_boundary(tmp_path):
    content = "AKIA" + "A" * 16
    (tmp_path / "at_limit.txt").write_text(content)
    (tmp_path / "image.PNG").write_text(content)
    hidden = tmp_path / "node_modules"
    hidden.mkdir()
    (hidden / "config.txt").write_text(content)
    hits = SecretScanner().scan_directory(str(tmp_path), max_file_size=len(content))
    assert [f["file"] for f in hits] == [str(tmp_path / "at_limit.txt")]


def test_directory_rejects_oversized_eligible_files(tmp_path):
    path = tmp_path / "too_large.txt"
    path.write_text("AKIA" + "A" * 16 + " ")
    with pytest.raises(RuntimeError, match="oversized file"):
        SecretScanner().scan_directory(str(tmp_path), max_file_size=20)


def test_unreadable_file_and_absent_directory_fail_closed(tmp_path, monkeypatch):
    path = tmp_path / "gone.txt"
    monkeypatch.setattr(type(path), "read_text", Mock(side_effect=PermissionError))
    with pytest.raises(RuntimeError, match="Secret scan could not read"):
        SecretScanner()._scan_file(path)
    with pytest.raises(FileNotFoundError, match="Secret scan directory is unavailable"):
        SecretScanner().scan_directory(str(tmp_path / "absent"))


def test_secret_scan_rejects_a_file_as_the_scan_root(tmp_path):
    path = tmp_path / "source.py"
    path.write_text("print('safe')\n")
    with pytest.raises(NotADirectoryError, match="not a directory"):
        SecretScanner().scan_directory(str(path))


def test_entropy_detects_one_alert_per_added_line():
    sample = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    findings = SecretScanner().scan_diff(f"+{sample} {sample}\n+{'a' * 50}")
    assert [f["rule_id"] for f in findings] == ["SECRET-HIGH-ENTROPY"]
    assert findings[0]["severity"] == "high"
    assert _shannon_entropy("") == 0
    assert _shannon_entropy("aaaa") == 0
    assert _shannon_entropy("abcd") == pytest.approx(2)


@pytest.mark.parametrize(
    ("severity", "level"),
    [
        ("CRITICAL", "error"),
        ("high", "error"),
        ("medium", "warning"),
        ("low", "note"),
        ("info", "note"),
        ("unexpected", "warning"),
    ],
)
def test_sarif_severity_and_location(severity, level):
    builder = SARIFBuilder(tool_name="test-tool", tool_version="1.2.3")
    builder.add_finding("RULE-1", "message", severity, "src/app.py", 7)
    report = json.loads(builder.to_json())
    assert report["version"] == "2.1.0"
    run = report["runs"][0]
    assert run["tool"]["driver"]["version"] == "1.2.3"
    assert run["tool"]["driver"]["name"] == "test-tool"
    assert run["results"][0]["level"] == level
    assert run["results"][0]["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "src/app.py"},
                "region": {"startLine": 7},
            }
        }
    ]


def test_sarif_deduplicates_rules_preserves_results_and_optional_metadata():
    builder = SARIFBuilder()
    builder.add_finding(
        "CVE-TEST", "x" * 250, "high", cve="CVE-TEST", help_uri="https://example.invalid/advisory"
    )
    builder.add_finding("CVE-TEST", "second location", "low", file_path="other.py")
    run = builder.build()["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 1
    assert len(rules[0]["shortDescription"]["text"]) == 200
    assert rules[0]["properties"] == {"cve": "CVE-TEST"}
    assert rules[0]["helpUri"] == "https://example.invalid/advisory"
    assert len(run["results"]) == 2
    assert "locations" not in run["results"][0]
    assert "region" not in run["results"][1]["locations"][0]["physicalLocation"]
    assert SARIFBuilder().build()["runs"][0]["results"] == []


def test_junit_counts_case_insensitive_failures_and_escapes_messages():
    findings = [
        {"rule_id": "A&B", "desc": "a < b & c", "severity": "HIGH", "file": "a.py"},
        {"rule_id": "B", "severity": "CrItIcAl"},
        {"rule_id": "C", "severity": "medium"},
        {},
    ]
    root = ElementTree.fromstring(  # noqa: S314 - fixture XML
        build_junit_xml(findings, suite_name="scan")
    )
    assert root.attrib["tests"] == "4"
    assert root.attrib["failures"] == "2"
    assert root.attrib["name"] == "scan"
    assert root[0].attrib["name"] == "A&B"
    assert root[0][0].attrib["message"] == "a < b & c"
    assert len(root.findall("testcase/failure")) == 2
    assert len(ElementTree.fromstring(build_junit_xml([]))) == 0  # noqa: S314 - fixture XML


def test_junit_round_trips_quotes_and_xml_content():
    root = ElementTree.fromstring(  # noqa: S314 - fixture XML
        build_junit_xml(
            [
                {
                    "rule_id": 'rule"one',
                    "file": "a&b.py",
                    "desc": 'a "quoted" finding',
                    "severity": "high",
                    "content": "<secret>&value",
                }
            ]
        )
    )
    assert root[0].attrib["name"] == 'rule"one'
    assert root[0][0].text == "<secret>&value"


@pytest.mark.parametrize(
    ("threshold", "severity", "blocks"),
    [
        ("high", "HIGH", True),
        ("high", "medium", False),
        ("critical", "high", False),
        ("critical", "critical", True),
        ("low", "low", True),
        ("info", "info", True),
        ("unknown", "medium", True),
    ],
)
def test_pipeline_gate_thresholds(cicd, monkeypatch, threshold, severity, blocks):
    findings = [{"severity": severity}]
    monkeypatch.setattr(cicd, "_run_vuln_scan", Mock(return_value=findings))
    if blocks:
        with pytest.raises(SystemExit) as exc:
            cicd.run(scan=True, severity_threshold=threshold, quiet=True)
        assert exc.value.code == 1
    else:
        result = cicd.run(scan=True, severity_threshold=threshold, quiet=True)
        assert result["gate_passed"] is True
        assert result["blocking_count"] == 0
        assert result["findings"] == findings


def test_pipeline_writes_sarif_before_blocking_and_reads_stdin(cicd, tmp_path, monkeypatch):
    key = "AKIA" + "A" * 16
    monkeypatch.setattr("sys.stdin", StringIO(f"+++ b/config.py\n+{key}"))
    report = tmp_path / "scan.sarif"
    with pytest.raises(SystemExit, match="1"):
        cicd.run(scan_secrets="-", scan_diff="-", output_sarif=str(report), quiet=True)
    result = json.loads(report.read_text())["runs"][0]["results"][0]
    assert result["ruleId"] == "SECRET-AWS-KEY"
    assert key not in result["message"]["text"]


def test_dependency_scan_fails_closed_when_scanner_module_is_unavailable(cicd, tmp_path):
    (tmp_path / "requirements.txt").write_text("example-package==1.0.0\n")
    cicd.kernel.get_module = Mock(return_value=None)

    with pytest.raises(RuntimeError, match="scanner module is unavailable"):
        cicd._run_vuln_scan(str(tmp_path))


def test_dependency_scan_fails_closed_when_scanner_raises(cicd, tmp_path):
    (tmp_path / "requirements.txt").write_text("example-package==1.0.0\n")
    scanner = Mock()
    scanner.run.side_effect = TimeoutError("scanner timed out")
    cicd.kernel.get_module = Mock(return_value=scanner)

    with pytest.raises(RuntimeError, match="Dependency vulnerability scan failed"):
        cicd._run_vuln_scan(str(tmp_path))


def test_dependency_scan_rejects_malformed_scanner_results(cicd, tmp_path):
    (tmp_path / "requirements.txt").write_text("example-package==1.0.0\n")
    scanner = Mock()
    scanner.run.return_value = {"status": "success"}
    cicd.kernel.get_module = Mock(return_value=scanner)

    with pytest.raises(RuntimeError, match="omitted dep_audit results"):
        cicd._run_vuln_scan(str(tmp_path))


def test_stdin_read_failure_is_not_converted_to_empty_diff(cicd, monkeypatch):
    class BrokenStdin:
        def read(self):
            raise OSError("stdin unavailable")

    monkeypatch.setattr("sys.stdin", BrokenStdin())
    with pytest.raises(OSError, match="stdin unavailable"):
        cicd.run(scan_secrets="-", scan_diff="-", quiet=True)


def test_package_exports_the_hardened_runtime():
    from shadow313.modules.cicd import CICDModule as ExportedCICDModule
    from shadow313.modules.cicd import SecretScanner as ExportedSecretScanner
    from shadow313.modules.cicd.cicd_module import CICDModule as HardenedCICDModule
    from shadow313.modules.cicd.strict_secret_scanner import SecretScanner as HardenedSecretScanner

    assert ExportedCICDModule is HardenedCICDModule
    assert ExportedSecretScanner is HardenedSecretScanner
    assert HardenedSecretScanner is SecretScanner


def test_generated_templates_do_not_mask_security_scan_failures():
    templates = (
        HARDENED_GITHUB_ACTIONS_WORKFLOW,
        HARDENED_GITLAB_CI_TEMPLATE,
    )
    assert all("|| true" not in template for template in templates)
    assert "set -o pipefail" in HARDENED_GITHUB_ACTIONS_WORKFLOW
    assert "set -euo pipefail" in cicd_module.PRE_COMMIT_HOOK


def test_active_cicd_sarif_identity_matches_nexus_v4(cicd):
    report = cicd._build_sarif([])
    driver = report["runs"][0]["tool"]["driver"]
    assert driver["version"] == "4.0.0"
    assert driver["informationUri"] == "https://github.com/piyyy314/Shadow313-Nexus"


def test_secret_scan_runtime_propagates_file_read_errors(cicd, monkeypatch, tmp_path):
    monkeypatch.setattr(
        "shadow313.modules.cicd.strict_secret_scanner.SecretScanner.scan_directory",
        Mock(side_effect=RuntimeError("incomplete secret scan")),
    )
    with pytest.raises(RuntimeError, match="incomplete secret scan"):
        cicd.run(scan_secrets=str(tmp_path), quiet=True)


def test_dependency_scan_uses_dep_audit_results(cicd, tmp_path):
    (tmp_path / "requirements.txt").write_text("example-package==1.0.0\n")
    scanner = Mock()
    scanner.run.return_value = {
        "findings": [],
        "dep_audit": [
            {
                "cve": "CVE-2026-0001",
                "package": "example-package",
                "severity": "HIGH",
                "cvss_v3": 8.1,
            }
        ],
    }
    cicd.kernel.get_module = Mock(return_value=scanner)

    findings = cicd._run_vuln_scan(str(tmp_path))

    assert len(findings) == 1
    assert findings[0]["cve"] == "CVE-2026-0001"
    assert findings[0]["severity"] == "high"
    assert findings[0]["source"].endswith("requirements.txt")
    with pytest.raises(SystemExit) as exc:
        cicd.run(scan=True, scan_path=str(tmp_path), threshold="high", quiet=True)
    assert exc.value.code == 1


def test_dependency_scan_discovers_all_supported_manifest_types(cicd, tmp_path):
    manifest_names = (
        "requirements.txt",
        "package.json",
        "go.mod",
        "Gemfile.lock",
        "Cargo.toml",
    )
    for name in manifest_names:
        (tmp_path / name).write_text("placeholder\n")
    scanner = Mock()
    scanner.run.return_value = {"dep_audit": []}
    cicd.kernel.get_module = Mock(return_value=scanner)

    assert cicd._run_vuln_scan(str(tmp_path)) == []
    scanned = {Path(call.kwargs["audit_deps"]).name for call in scanner.run.call_args_list}
    assert scanned == set(manifest_names)


def test_dependency_scan_rejects_error_records(cicd, tmp_path):
    (tmp_path / "requirements.txt").write_text("example-package==1.0.0\n")
    scanner = Mock()
    scanner.run.return_value = {"dep_audit": [{"error": "malformed manifest"}]}
    cicd.kernel.get_module = Mock(return_value=scanner)

    with pytest.raises(RuntimeError, match="Dependency audit failed"):
        cicd._run_vuln_scan(str(tmp_path))


def test_secret_scan_rejects_invalid_utf8(tmp_path):
    path = tmp_path / "invalid.py"
    path.write_bytes(b"\xff\xfe\xfa")
    with pytest.raises(RuntimeError, match="Secret scan could not read"):
        SecretScanner().scan_file(str(path))


def test_secret_scan_rejects_symlinked_files(tmp_path):
    target = tmp_path / "target.py"
    target.write_text("print('safe')\n")
    link = tmp_path / "linked.py"
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")
    with pytest.raises(RuntimeError, match="symlinked file"):
        SecretScanner().scan_directory(str(tmp_path))


@pytest.mark.parametrize("extension", [".lock", ".svg", ".min.js", ".min.css", ".map"])
def test_secret_scan_includes_text_bearing_extensions(tmp_path, extension):
    path = tmp_path / f"credential{extension}"
    path.write_text("AKIA" + "A" * 16)
    findings = SecretScanner().scan_directory(str(tmp_path))
    assert any(finding["rule_id"] == "SECRET-AWS-KEY" for finding in findings)


def test_dependency_scan_normalizes_cvss_none_to_info(cicd, tmp_path):
    (tmp_path / "requirements.txt").write_text("example-package==1.0.0")
    scanner = Mock()
    scanner.run.return_value = {
        "dep_audit": [{"cve": "CVE-2026-0002", "severity": "NONE", "cvss_v3": 0.0}]
    }
    cicd.kernel.get_module = Mock(return_value=scanner)

    findings = cicd._run_vuln_scan(str(tmp_path))

    assert findings[0]["severity"] == "info"


def test_secret_scan_rejects_symlinked_directories(tmp_path):
    target = tmp_path / "outside"
    target.mkdir()
    linked = tmp_path / "linked"
    try:
        linked.symlink_to(target, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")
    with pytest.raises(RuntimeError, match="symlinked directory"):
        SecretScanner().scan_directory(str(tmp_path))


def test_missing_diff_file_does_not_become_a_clean_literal(cicd, tmp_path):
    missing = tmp_path / "missing.patch"
    with pytest.raises(FileNotFoundError, match="diff file does not exist"):
        cicd.run(scan_secrets=str(tmp_path), scan_diff=str(missing), quiet=True)


def test_dependency_scan_rejects_symlinked_manifest(cicd, tmp_path):
    target = tmp_path / "target-package.json"
    target.write_text('{"dependencies": {}}')
    link = tmp_path / "package.json"
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")
    with pytest.raises(RuntimeError, match="symlinked manifest"):
        cicd._run_vuln_scan(str(tmp_path))


def test_dependency_scan_rejects_symlinked_directories(cicd, tmp_path):
    target = tmp_path / "external"
    target.mkdir()
    (target / "package.json").write_text('{"dependencies": {}}')
    linked = tmp_path / "linked"
    try:
        linked.symlink_to(target, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")
    with pytest.raises(RuntimeError, match="symlinked directory"):
        cicd._run_vuln_scan(str(tmp_path))
