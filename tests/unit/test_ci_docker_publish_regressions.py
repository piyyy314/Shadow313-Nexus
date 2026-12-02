"""Regression tests for CI package publishing and container Python compatibility."""
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_publish_jobs_stage_only_python_distributions() -> None:
    workflow = (ROOT / ".github/workflows/shadow313-ci.yml").read_text(encoding="utf-8")

    assert workflow.count("name: Stage only Python distributions") == 2
    assert workflow.count("packages-dir: dist/publish/") == 2
    assert "packages=(dist/*.whl dist/*.tar.gz)" in workflow
    assert 'cp -- "${packages[@]}" dist/publish/' in workflow
    assert "No wheel or source distribution found in dist/" in workflow
    assert "twine check dist/*.whl dist/*.tar.gz" in workflow


def test_default_dockerfile_is_digest_pinned_wolfi_and_debian_is_reference_only() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    legacy = (ROOT / "Dockerfile.debian").read_text(encoding="utf-8")

    assert "FROM cgr.dev/chainguard/wolfi-base@sha256:" in dockerfile
    assert "FROM python:" not in dockerfile
    assert "FROM nexus AS default" in dockerfile
    assert "FROM python:3.12-slim-trixie" in legacy
    assert "LEGACY DEBIAN TRIXIE BASELINE" in legacy


def test_buildx_uses_supported_no_cache_filters_input() -> None:
    workflow = (ROOT / ".github/workflows/shadow313-ci.yml").read_text(encoding="utf-8")
    assert "no-cache-filters:" in workflow
    assert "builder,nexus-builder,nmap-builder,nexus" in workflow
    assert "production-base,production" not in workflow
    assert "no-cache-filter:" not in workflow


def test_nightly_security_scanners_do_not_mask_build_or_safety_failures() -> None:
    workflow = (ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")
    assert "safety==3.8.1" in workflow
    assert "nightly-safety.json || true" not in workflow
    assert "docker build --pull --target production -t shadow313-scan:nightly ." in workflow
    assert "checkov -f Dockerfile --framework dockerfile" in workflow
    assert "checkov -f docker-compose.yml --framework yaml" in workflow


def test_pr_safety_scanner_does_not_pin_incompatible_cli_dependencies() -> None:
    workflow = (ROOT / ".github/workflows/pr-checks.yml").read_text(encoding="utf-8")
    assert "safety==3.8.1" in workflow
    assert "typer<0.13" not in workflow
    assert "click<8.2" not in workflow
