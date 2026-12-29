"""Behavioral coverage for the CI submodules introduced in PR #86."""

import json
from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock
from xml.etree import ElementTree

import pytest

from shadow313.modules.cicd.cicd_module import CICDModule
from shadow313.modules.cicd.junit_builder import build_junit_xml
from shadow313.modules.cicd.sarif_builder import SARIFBuilder
from shadow313.modules.cicd.secret_scanner import SecretScanner, _shannon_entropy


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
    assert "[REDACTED_AWS_KEY]" in hits[0]["content"]


def test_directory_skips_ignored_and_oversized_files_at_size_boundary(tmp_path):
    content = "AKIA" + "A" * 16
    (tmp_path / "at_limit.txt").write_text(content)
    (tmp_path / "too_large.txt").write_text(content + " ")
    (tmp_path / "image.PNG").write_text(content)
    hidden = tmp_path / "node_modules"
    hidden.mkdir()
    (hidden / "config.txt").write_text(content)
    hits = SecretScanner().scan_directory(str(tmp_path), max_file_size=len(content))
    assert [f["file"] for f in hits] == [str(tmp_path / "at_limit.txt")]


def test_unreadable_file_and_absent_directory_fail_closed(tmp_path, monkeypatch):
    path = tmp_path / "gone.txt"
    monkeypatch.setattr(type(path), "read_text", Mock(side_effect=PermissionError))
    file_findings = SecretScanner()._scan_file(path)
    assert len(file_findings) == 1
    assert file_findings[0]["rule_id"] == "SECRET-SCAN-READ-ERROR"
    assert file_findings[0]["severity"] == "critical"
    assert file_findings[0]["error"] == "PermissionError"
    assert file_findings[0]["content"] == ""

    root_findings = SecretScanner().scan_directory(str(tmp_path / "absent"))
    assert len(root_findings) == 1
    assert root_findings[0]["rule_id"] == "SECRET-SCAN-PATH-ERROR"
    assert root_findings[0]["severity"] == "critical"


def test_secret_scan_rejects_file_as_scan_root(tmp_path):
    path = tmp_path / "not-a-directory.txt"
    path.write_text("no secrets here")
    findings = SecretScanner().scan_directory(str(path))
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SECRET-SCAN-PATH-ERROR"
    assert findings[0]["error"] == "NotADirectoryError"
    assert findings[0]["severity"] == "critical"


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

    with pytest.raises(RuntimeError, match="invalid result"):
        cicd._run_vuln_scan(str(tmp_path))



def test_secret_scan_propagates_nested_directory_traversal_errors(tmp_path, monkeypatch):
    import os
    from pathlib import Path

    from shadow313.modules.cicd import secret_scanner

    nested = tmp_path / "nested"
    nested.mkdir()
    original_scandir = os.scandir

    def failing_scandir(path):
        if Path(path) == nested:
            raise PermissionError("directory access denied")
        return original_scandir(path)

    monkeypatch.setattr(secret_scanner.os, "scandir", failing_scandir)
    findings = SecretScanner().scan_directory(str(tmp_path))
    errors = [item for item in findings if item["rule_id"] == "SECRET-SCAN-TRAVERSAL-ERROR"]
    assert len(errors) == 1
    assert errors[0]["severity"] == "critical"
    assert errors[0]["error"] == "PermissionError"
    assert "directory access denied" not in json.dumps(errors)


def test_secret_scan_does_not_follow_symlink_files_or_directories(tmp_path):
    import os

    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    secret = outside / "credential.txt"
    secret.write_text("AKIA" + "A" * 16)
    root = tmp_path / "scan"
    root.mkdir()
    try:
        (root / "linked-file.txt").symlink_to(secret)
        (root / "linked-dir").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this platform")

    assert SecretScanner().scan_directory(str(root)) == []


def test_secret_scan_ignores_compound_minified_extensions(tmp_path):
    path = tmp_path / "bundle.min.js"
    path.write_text("AKIA" + "A" * 16)
    assert SecretScanner().scan_directory(str(tmp_path)) == []


def test_secret_report_redaction_covers_all_supported_credential_families():
    samples = [
        "aws_secret_access_key=" + "A" * 40,
        "ghp_" + "A" * 36,
        "github_pat_" + "A" * 82,
        "xoxb-" + "A" * 20,
        "AIza" + "A" * 35,
        "sk_live_" + "A" * 24,
        "SG." + "A" * 22 + "." + "B" * 43,
        "eyJ" + "A" * 20 + "." + "B" * 20 + "." + "C" * 20,
        "api_key=" + "A" * 24,
        "db_password='sensitive-password-value'",
        "password='another-sensitive-value'",
        "-----BEGIN PRIVATE KEY-----",
        "a" * 64,
    ]
    for secret in samples:
        redacted = SecretScanner._redact(secret)
        assert secret not in redacted
        assert "REDACTED" in redacted or "************" in redacted


def test_secret_snippet_redacts_full_value_before_truncation(tmp_path):
    key = "AKIA" + "A" * 16
    line = ("x" * 110) + key
    path = tmp_path / "late-secret.txt"
    path.write_text(line + "\n")
    findings = SecretScanner().scan_directory(str(tmp_path))
    assert len(findings) == 1
    assert key not in findings[0]["content"]
    assert "[REDACTED_AWS_KEY]" in findings[0]["content"]


def test_file_scan_redacts_high_entropy_candidate_values(tmp_path):
    candidate = "aB3dE5gH7jK9mN2pQ4rS6tV8xY0zA1cD3fG5hJ7kL9"
    path = tmp_path / "high-entropy.txt"
    path.write_text(candidate + "\n")
    hits = [
        finding for finding in SecretScanner().scan_directory(str(tmp_path))
        if finding["rule_id"] == "SECRET-HIGH-ENTROPY"
    ]
    assert hits
    assert candidate not in hits[0]["content"]
    assert hits[0]["content"] == "[REDACTED: high-entropy value]"


def test_cicd_dependency_scan_consumes_dep_audit_results(tmp_path, cicd):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("example-package==1.2.3\n")

    class VulnerabilityModule:
        def run(self, **kwargs):
            assert kwargs["audit_deps"] == str(manifest)
            return {
                "dep_audit": [
                    {"cve": "CVE-2026-0001", "package": "example-package", "severity": "high"}
                ]
            }

    cicd.kernel.get_module = lambda name: VulnerabilityModule() if name == "vuln" else None
    findings = cicd._run_vuln_scan(str(tmp_path))
    assert len(findings) == 1
    assert findings[0]["cve"] == "CVE-2026-0001"
    assert findings[0]["source"] == str(manifest)


def test_cicd_dependency_scan_missing_module_fails_closed(tmp_path, cicd):
    (tmp_path / "requirements.txt").write_text("example-package==1.2.3\n")
    cicd.kernel.get_module = lambda name: None

    findings = cicd._run_vuln_scan(str(tmp_path))
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "DEPENDENCY-SCAN-UNAVAILABLE"
    assert findings[0]["severity"] == "critical"


def test_cicd_dependency_scan_error_record_fails_closed(tmp_path, cicd):
    (tmp_path / "requirements.txt").write_text("example-package==1.2.3\n")

    class VulnerabilityModule:
        def run(self, **kwargs):
            return {"dep_audit": [{"error": "unsupported or malformed manifest"}]}

    cicd.kernel.get_module = lambda name: VulnerabilityModule() if name == "vuln" else None
    findings = cicd._run_vuln_scan(str(tmp_path))
    assert findings[0]["rule_id"] == "DEPENDENCY-SCAN-ERROR"
    assert findings[0]["severity"] == "critical"


def test_cicd_dependency_scan_exception_fails_closed(tmp_path, cicd):
    (tmp_path / "requirements.txt").write_text("example-package==1.2.3\n")

    class VulnerabilityModule:
        def run(self, **kwargs):
            raise RuntimeError("simulated dependency audit failure")

    cicd.kernel.get_module = lambda name: VulnerabilityModule() if name == "vuln" else None
    findings = cicd._run_vuln_scan(str(tmp_path))
    assert findings[0]["rule_id"] == "DEPENDENCY-SCAN-ERROR"
    assert findings[0]["severity"] == "critical"
