"""Regression tests for the required container security workflow contract."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALIDATION = ROOT / ".github/workflows/shadow313-validate.yml"
CONTAINER_GATE = ROOT / ".github/workflows/container-security-gate.yml"


def test_required_container_gate_is_a_validation_dependency() -> None:
    workflow = VALIDATION.read_text(encoding="utf-8")
    assert "container-security-gate:" in workflow
    assert "uses: ./.github/workflows/container-security-gate.yml" in workflow
    required_jobs = (
        "needs: [file-integrity, html-validation, python-validation, "
        "config-validation, git-hygiene, python-tests, shell-validation, "
        "container-security-gate]"
    )
    assert required_jobs in workflow
    assert '"container-security-gate:${{ needs.container-security-gate.result }}"' in workflow


def test_required_container_gate_cannot_be_treated_as_skipped_success() -> None:
    workflow = VALIDATION.read_text(encoding="utf-8")
    assert '[ "$result" = "skipped" ] && [ "$job" != "container-security-gate" ]' in workflow
    assert 'else echo "  FAIL $job ($result)"; failed=$((failed+1)); fi' in workflow


def test_container_policy_fails_closed_and_retains_evidence() -> None:
    workflow = CONTAINER_GATE.read_text(encoding="utf-8")
    assert "Required Wolfi container security scans" in workflow
    assert "required Trivy JSON report is missing" in workflow
    assert "Trivy report has no Results array" in workflow
    assert 'severity in {"CRITICAL", "HIGH"}' in workflow
    assert "raise SystemExit" in workflow
    assert "Upload container security evidence" in workflow
    assert "if-no-files-found: error" in workflow


def test_runtime_comparison_is_not_part_of_required_gate() -> None:
    required_gate = CONTAINER_GATE.read_text(encoding="utf-8")
    assert "Compare Wolfi and Debian runtime images" not in required_gate
