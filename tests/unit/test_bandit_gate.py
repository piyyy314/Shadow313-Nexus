"""Regression tests for the commit-bound Bandit report gate."""
from scripts.security.bandit_gate import evaluate_report


def finding(severity: str) -> dict[str, str]:
    return {
        "issue_severity": severity,
        "filename": "shadow313/example.py",
        "line_number": 12,
        "test_id": "B999",
    }


def test_low_and_medium_findings_are_retained_without_failing_gate():
    passed, message = evaluate_report(
        {"errors": [], "results": [finding("LOW"), finding("MEDIUM")]}
    )
    assert passed is True
    assert "MEDIUM=1" in message
    assert "LOW=1" in message


def test_high_severity_finding_fails_gate():
    passed, message = evaluate_report(
        {"errors": [], "results": [finding("HIGH")]}
    )
    assert passed is False
    assert "High-severity findings fail the gate" in message
    assert "shadow313/example.py:12" in message


def test_scanner_error_fails_gate_even_with_no_findings():
    passed, message = evaluate_report(
        {"errors": [{"filename": "unreadable.py", "error": "parse failure"}], "results": []}
    )
    assert passed is False
    assert "Bandit scan incomplete" in message


def test_missing_results_list_fails_closed():
    passed, message = evaluate_report({"errors": []})
    assert passed is False
    assert "missing a valid results list" in message
