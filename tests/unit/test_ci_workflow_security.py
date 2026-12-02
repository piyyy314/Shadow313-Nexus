"""Regression tests for CI security configuration and local artifact paths."""

import ast
import asyncio
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

import shadow313.tools.redteam.ghosthttp as ghosthttp
from shadow313.modules.cicd.pipeline import CICDPipeline
from shadow313.v4.detection import adaptive_defense_loop

ROOT = Path(__file__).resolve().parents[2]


def test_gitleaks_workflows_use_the_official_scanners():
    pr_workflow = (ROOT / ".github" / "workflows" / "pr-checks.yml").read_text(
        encoding="utf-8"
    )
    nightly_workflow = (ROOT / ".github" / "workflows" / "security-scan.yml").read_text(
        encoding="utf-8"
    )
    assert "uses: gitleaks/gitleaks-action@e0c47f4f8be36e29cdc102c57e68cb5cbf0e8d1e" in pr_workflow
    assert "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}" in pr_workflow
    assert "go install github.com/zricethezav/gitleaks/v8@v8.30.1" in nightly_workflow
    assert "gitleaks git --redact --exit-code 1 --log-opts=\"--all\" ." in nightly_workflow


def test_cicd_pipeline_detects_hardcoded_passwords(tmp_path):
    secret_file = tmp_path / "settings.py"
    secret_file.write_text('password = "sample-secret-value-123"\n', encoding="utf-8")

    result = CICDPipeline().scan_secrets([str(secret_file)])

    assert result["passed"] is False
    assert result["secrets_found"] == 1
    assert result["findings"][0]["type"] == "Hardcoded Password"


def test_adl_artifacts_use_a_configurable_state_directory():
    paths = (
        adaptive_defense_loop.ADL_LOG_PATH,
        adaptive_defense_loop.ADL_REPORT_PATH,
        adaptive_defense_loop.EVOLVED_RULES,
    )
    assert all(path.parent == adaptive_defense_loop.STATE_DIR for path in paths)
    temp_dir = Path(tempfile.gettempdir())
    assert all(path.parent != temp_dir for path in paths)


def test_ghosthttp_returns_anomaly_for_slow_response_without_type_error():
    class DelayedClient:
        def __init__(self):
            self.delays = iter((0.7, 0.1, 0.1, 0.1, 0.1))

        async def get(self, url: str) -> SimpleNamespace:
            await asyncio.sleep(next(self.delays))
            return SimpleNamespace(status_code=200)

    result = asyncio.run(
        ghosthttp.GhostHTTP._timing_analysis(
            None,
            DelayedClient(),
            "https://example.test",
        )
    )

    assert len(result["anomalies"]) == 1
    assert result["anomalies"][0]["ms"] > 500


def test_mypy_checks_changed_files_and_ignores_missing_imports():
    workflow = (ROOT / ".github" / "workflows" / "shadow313-ci.yml").read_text(
        encoding="utf-8"
    )
    assert 'changed_files+=("$file")' in workflow
    assert 'mypy "${files[@]}" --ignore-missing-imports' in workflow


def test_pr_checks_lint_and_security_gates_fail_closed():
    workflow = (ROOT / ".github" / "workflows" / "pr-checks.yml").read_text(
        encoding="utf-8"
    )
    assert "Run Ruff on changed Python files" in workflow
    assert "Run Black on changed Shadow313 files" in workflow
    assert "Run yamllint on changed workflow files" in workflow
    assert "name: SAST (Bandit)" in workflow
    assert "name: Semgrep OSS SAST" in workflow
    bandit_job = workflow.split("  sast:", 1)[1].split("  semgrep:", 1)[0]
    semgrep_job = workflow.split("  semgrep:", 1)[1].split("  secret-scan:", 1)[0]
    assert "Install Semgrep OSS" not in bandit_job
    assert "Install Semgrep OSS" in semgrep_job
    assert "name: Secret Detection (Gitleaks)" in workflow
    assert "uses: gitleaks/gitleaks-action@e0c47f4f8be36e29cdc102c57e68cb5cbf0e8d1e" in workflow
    assert "name: Dependency Scan (pip-audit + Safety)" in workflow
    assert "pip-audit==2.7.3" in workflow
    assert "safety==3.8.1" in workflow
    for line in workflow.splitlines():
        if any(
            command in line
            for command in ("ruff check", "black --check", "yamllint -c", "pip-audit")
        ):
            assert "|| true" not in line



def test_nightly_security_scanners_do_not_hide_tool_failures():
    workflow = (ROOT / ".github" / "workflows" / "security-scan.yml").read_text(
        encoding="utf-8"
    )
    assert "safety==3.8.1" in workflow
    assert "pip freeze --exclude-editable > requirements-audit-resolved.txt" in workflow
    assert "safety-env/bin/safety\" check --json --check-unpinned-requirements --save-json nightly-safety.json -r requirements-audit-resolved.txt > /dev/null" in workflow
    assert "Safety report unavailable or invalid" in workflow
    assert "safety_report.get(\"report_meta\")" in workflow
    assert "> nightly-safety.json" not in workflow
    assert "pip-audit --local --skip-editable" in workflow
    assert "pip-audit --desc --format json -o nightly-pip-audit-requirements.json -r requirements.txt" in workflow
    assert "pip-audit==2.10.1" in workflow
    assert "bandit==1.9.4" in workflow
    assert "Enforce dependency and SAST results" in workflow
    assert "BANDIT_OUTCOME" in workflow
    assert "--exit-zero" in workflow
    assert "--severity-level high" not in workflow
    assert "issue_severity" in workflow
    assert "high severity" in workflow
    assert "--full-report --json" not in workflow
    assert workflow.index("pip-audit --local") < workflow.index("pip freeze --exclude-editable") < workflow.index("safety-env")
    assert "requirements-audit-resolved.txt" in workflow
    assert "bandit -r shadow313/ nexus_toolkit/" in workflow
    assert "docker build --target production -t shadow313-scan:nightly . || true" not in workflow


def test_nightly_security_scan_runs_for_security_relevant_pull_requests():
    workflow = (ROOT / ".github" / "workflows" / "security-scan.yml").read_text(
        encoding="utf-8"
    )
    assert "  pull_request:" in workflow
    assert "    branches:" in workflow
    assert "      - master" in workflow
    for path in (
        ".github/workflows/security-scan.yml",
        "Dockerfile",
        "docker-compose.yml",
        "pyproject.toml",
        "requirements*.txt",
        "shadow313/**",
        "nexus_toolkit/**",
        "scripts/**",
    ):
        assert f'      - "{path}"' in workflow


def test_trivy_scan_archives_json_diagnostics_when_threshold_fails():
    workflow = (ROOT / ".github" / "workflows" / "security-scan.yml").read_text(
        encoding="utf-8"
    )
    assert "Run Trivy container scan (single-source JSON)" in workflow
    assert 'scanners: "vuln,secret"' in workflow
    assert 'severity: "CRITICAL,HIGH"' in workflow
    assert 'format: "json"' in workflow
    assert 'output: "trivy-container.json"' in workflow
    assert 'exit-code: "0"' in workflow
    assert "Convert Trivy JSON to SARIF" in workflow
    assert "--format sarif" in workflow
    assert "--output trivy-container.sarif" in workflow
    assert "trivy-container.json" in workflow


def test_runtime_images_copy_only_installed_dependencies_from_build_stages():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    legacy = (ROOT / "Dockerfile.debian").read_text(encoding="utf-8")

    builder_start = dockerfile.index(" AS builder")
    production_start = dockerfile.index(" AS production")
    nexus_builder_start = dockerfile.index("FROM builder AS nexus-builder")
    nexus_start = dockerfile.index(" AS nexus\n")
    test_builder_start = dockerfile.index("FROM nexus-builder AS nexus-test-builder")
    default_start = dockerfile.index("FROM nexus AS default")

    builder_stage = dockerfile[builder_start:production_start]
    production_stage = dockerfile[production_start:nexus_builder_start]
    nexus_stage = dockerfile[nexus_start:test_builder_start]
    test_stages = dockerfile[test_builder_start:default_start]

    assert "uv pip install --python /usr/bin/python3.12 --prefix=/install ." in builder_stage
    assert '"msgpack==1.2.3"' in builder_stage
    assert '"urllib3==2.8.0"' in builder_stage
    assert "COPY --from=builder /install /usr/local" in production_stage
    assert "python-3.12 uv" in builder_stage
    assert "apk add --no-cache python-3.12 bash" in production_stage
    assert "apk add --no-cache python-3.12 uv" not in production_stage
    assert "USER 1000:1000" in production_stage
    assert "ln -sf /usr/bin/python3.12 /usr/bin/python" in production_stage
    assert "USER 1000:1000" in nexus_stage
    assert "COPY --from=nexus-builder /install /usr/local" in nexus_stage
    assert "build-base" not in nexus_stage
    assert "python-3.12-dev" not in nexus_stage
    assert "python-3.12-dev" in test_stages
    assert "FROM nexus AS default" in dockerfile
    assert "FROM python:" not in dockerfile
    assert "FROM python:3.12-slim-trixie" in legacy
    assert "LEGACY DEBIAN TRIXIE BASELINE" in legacy


def test_compose_audit_uses_yaml_framework_for_compose():
    workflow = (ROOT / ".github" / "workflows" / "security-scan.yml").read_text(
        encoding="utf-8"
    )
    assert "name: Dockerfile and Compose Security Audit" in workflow
    assert "Run Checkov on Dockerfile" in workflow
    assert "checkov -f Dockerfile" in workflow
    assert "--framework dockerfile" in workflow
    assert "checkov -f docker-compose.yml --framework yaml --output cli" in workflow
    assert "Verify Compose hardening assertions" in workflow
    assert "with open('docker-compose.yml') as f:" in workflow


def test_api_and_predeploy_validation_do_not_suppress_setup_or_test_failures():
    api_workflow = (ROOT / ".github" / "workflows" / "shadow313-api-validate.yml").read_text(
        encoding="utf-8"
    )
    predeploy_workflow = (ROOT / ".github" / "workflows" / "shadow313-validate.yml").read_text(
        encoding="utf-8"
    )
    for workflow in (api_workflow, predeploy_workflow):
        for line in workflow.splitlines():
            if "pip install -e" in line:
                assert not line.rstrip().endswith("|| true")
    assert "--cov=shadow313 --cov-report=term-missing 2>&1 || true" not in predeploy_workflow
    assert "python3 -m pytest tests/" in predeploy_workflow


def test_changed_workflows_have_clean_end_of_file_formatting():
    for name in (
        "pr-checks.yml",
        "security-scan.yml",
        "shadow313-api-validate.yml",
        "shadow313-validate.yml",
    ):
        content = (ROOT / ".github" / "workflows" / name).read_text(
            encoding="utf-8"
        )
        assert content.endswith("\n")
        assert not content.endswith("\n\n")


def test_primary_ci_security_scanners_are_pinned_to_shared_versions():
    workflow = (ROOT / ".github" / "workflows" / "shadow313-ci.yml").read_text(
        encoding="utf-8"
    )
    dev_requirements = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
    assert "bandit==1.9.4" in workflow
    assert "pip-audit==2.10.1" in workflow
    assert "bandit>=1.9.4" in dev_requirements
    assert "pip-audit>=2.10.1" in dev_requirements


def test_nightly_trivy_scan_preserves_findings_and_fails_closed():
    workflow = (ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")
    assert 'severity: "CRITICAL,HIGH"' in workflow
    assert 'exit-code: "0"' in workflow
    assert "Enforce actionable Trivy findings" in workflow
    assert 'severity == "CRITICAL"' in workflow
    assert 'item["fixed"]' in workflow
    assert "::warning::" in workflow
    assert "::error::" in workflow
    assert 'version: "v0.76.2"' in workflow
    assert "--output trivy-container.sarif" in workflow
    archive_start = workflow.index("      - name: Archive Trivy SARIF for diagnosis")
    archive_end = workflow.index("\n      - name:", archive_start + 1)
    archive_step = workflow[archive_start:archive_end]
    assert "path: |" in archive_step
    assert "trivy-container.sarif" in archive_step
    assert "trivy-container.json" in archive_step
    assert "if-no-files-found: warn" in archive_step


def test_runtime_requirements_exclude_ci_scanners_and_test_tools():
    runtime = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    development = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").lower()
    assert "-r requirements.txt" in development
    for package in ("bandit", "pip-audit", "safety", "pytest", "pytest-asyncio", "pytest-cov"):
        assert not any(line.strip().startswith(package) for line in runtime.splitlines())
    for package in ("bandit", "pip-audit", "pytest", "pytest-asyncio", "pytest-cov"):
        assert any(line.strip().startswith(package) for line in development.splitlines())
    assert not any(line.strip().startswith("safety") for line in development.splitlines())


def test_md5_fingerprints_are_nonsecurity_and_bandit_b324_is_enabled():
    workflow = (ROOT / ".github" / "workflows" / "shadow313-ci.yml").read_text(
        encoding="utf-8"
    )
    assert "B324" not in workflow

    md5_paths = (
        ROOT / "shadow313" / "modules" / "cicd" / "pipeline.py",
        ROOT / "shadow313" / "tools" / "redteam" / "ghosthttp.py",
        ROOT / "shadow313" / "v4" / "detection" / "advanced_detection_layer.py",
    )
    for path in md5_paths:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "hashlib"
            and node.func.attr == "md5"
        ]
        assert calls, f"Expected a documented compatibility fingerprint in {path}"
        for call in calls:
            usedforsecurity = next(
                (keyword.value for keyword in call.keywords if keyword.arg == "usedforsecurity"),
                None,
            )
            assert (
                isinstance(usedforsecurity, ast.Constant)
                and usedforsecurity.value is False
            ), f"{path}:{call.lineno} must mark MD5 as non-security use"

    adl_path = ROOT / "shadow313" / "v4" / "detection" / "adaptive_defense_loop.py"
    adl_tree = ast.parse(adl_path.read_text(encoding="utf-8"), filename=str(adl_path))
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "hashlib"
        and node.func.attr == "md5"
        for node in ast.walk(adl_tree)
    )


def test_secret_scanner_fixture_catalog_is_present_and_well_formed():
    fixture_path = ROOT / "scripts" / "secret-fixtures.json"
    fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))

    assert fixtures
    for source_path, fingerprints in fixtures.items():
        assert source_path and not Path(source_path).is_absolute()
        assert fingerprints
        assert all(
            len(fingerprint) == 64
            and all(character in "0123456789abcdef" for character in fingerprint)
            for fingerprint in fingerprints
        )


def test_publish_jobs_stage_only_distributions():
    workflow = (ROOT / ".github" / "workflows" / "shadow313-ci.yml").read_text(
        encoding="utf-8"
    )
    assert "twine check dist/*.whl dist/*.tar.gz" in workflow
    publish_section = workflow[
        workflow.index("# ── Publish to TestPyPI") : workflow.index("# ── Docker Build")
    ]
    assert publish_section.count("name: Stage only Python distributions") == 2
    assert publish_section.count("packages-dir: dist/publish/") == 2
    assert publish_section.count("packages=(dist/*.whl dist/*.tar.gz)") == 2
    assert publish_section.count("No wheel or source distribution found in dist/.") == 2

def test_release_workflow_uses_python_yaml_import_name():
    workflow = (ROOT / ".github" / "workflows" / "build-release.yml").read_text(encoding="utf-8")
    assert workflow.count("--hidden-import yaml") == 2
    assert "--hidden-import pyyaml" not in workflow
    dispatch = workflow.split("workflow_dispatch:", 1)[1].split("\n\npermissions:", 1)[0]
    assert "inputs:" not in dispatch
    assert "if: startsWith(github.ref, 'refs/tags/v')" in workflow


def test_push_helper_recommends_github_cli_authentication():
    script = (ROOT / "push-to-github.ps1").read_text(encoding="utf-8")
    assert "gh auth login" in script
    assert "gh auth setup-git" in script
    assert "https://<TOKEN>@" not in script


def test_legacy_direct_to_master_scripts_are_retired():
    retired = (
        "deploy_to_laptop.ps1",
        "scripts/fix-and-push.ps1",
        "scripts/push-and-fix-all.ps1",
        "scripts/cleanup-repo.ps1",
        "scripts/push-sandbox-fixes.ps1",
        "scripts/shadow313-one-shot-setup.ps1",
        "scripts/shadow313-repo-rebuild.ps1",
        "scripts/shadow313-laptop-full-fix.ps1",
        "scripts/shadow313-profile-audit-and-fix.ps1",
        "scripts/apply-sandbox-fixes.ps1",
    )
    assert all(not (ROOT / path).exists() for path in retired)


def test_complete_system_fix_does_not_embed_pat_in_git_remote():
    script = (ROOT / "scripts" / "shadow313-complete-system-fix.ps1").read_text(encoding="utf-8")
    assert "gh auth setup-git" in script
    assert "https://piyyy314:$Token@" not in script


def test_complete_system_fix_uses_github_cli_without_token_remote():
    script = (ROOT / "scripts" / "shadow313-fix-all.ps1").read_text(encoding="utf-8")
    assert "gh auth status --hostname github.com" in script
    assert "git pull --ff-only origin master" in script
    assert "$Token" not in script
    assert "https://piyyy314:$Token@" not in script
    assert "git remote set-url origin" not in script

def test_repository_governance_baseline_files_exist():
    for relative in (
        ".github/CODEOWNERS",
        ".github/pull_request_template.md",
        ".github/ISSUE_TEMPLATE/feature_request.md",
        ".github/ISSUE_TEMPLATE/config.yml",
        "docs/adr/README.md",
        "docs/adr/0001-hosting-boundaries.md",
        "docs/ARCHITECTURE_AUDIT_2026-11-22.md",
        "docs/LEGACY_AUTOMATION.md",
    ):
        assert (ROOT / relative).is_file(), relative

def test_ssp_document_is_explicitly_unverified_and_not_a_compliance_claim():
    document = (ROOT / "docs" / "S313-SSP-2026-001.md").read_text(encoding="utf-8").lower()
    assert "not an approved system security plan" in document
    assert "not evidence" in document
    assert "not assessed" in document
    assert "reference frameworks only" in document


def test_ssp_document_contains_no_unverified_operational_or_personal_claims():
    document = (ROOT / "docs" / "S313-SSP-2026-001.md").read_text(encoding="utf-8").lower()
    for unsupported in (
        "100% detection rate", "$4.2b", "zero competitors", "azure ad b2c",
        "fips 140-2 key vault hsm", "ottawa, on", "daily automated backup",
        "satisfies: nist", "fully implemented",
    ):
        assert unsupported not in document, unsupported


def test_full_nexus_runtime_uses_wolfi_packages_and_required_tools():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    nexus_stage = dockerfile.split(" AS nexus\n", 1)[1].split(
        "FROM nexus-builder AS nexus-test-builder", 1
    )[0]

    for obsolete in ("apt-get", "python3-dev=", "libpcap-dev", "bind9-dnsutils", "ldnsutils"):
        assert obsolete not in nexus_stage
    for package in (
        "whois",
        "nmap",
        "tcpdump",
        "iputils",
        "procps",
        "iproute2",
        "net-tools",
        "openssl-4.0",
        "zlib",
    ):
        assert package in nexus_stage
    assert "apk add --no-cache" in nexus_stage
    assert 'for tool in ps ss netstat ip nmap nping ncat tcpdump whois ping; do' in nexus_stage
    assert "nmap --version" in nexus_stage
    assert "tcpdump --version" in nexus_stage


def test_nightly_trivy_scan_covers_full_nexus_runtime():
    workflow = (ROOT / ".github" / "workflows" / "security-scan.yml").read_text(
        encoding="utf-8"
    )
    assert "nexus-container-scan:" in workflow
    assert "docker build --pull --target nexus -t shadow313-scan:nexus ." in workflow
    assert 'output: "trivy-nexus.json"' in workflow
    assert "--output trivy-nexus.sarif" in workflow
    assert "trivy-nexus.sbom.json" in workflow
    assert "category: trivy-nexus" in workflow


def test_wolfi_security_policy_fails_closed_without_masking_legacy_debian_findings():
    workflow = (ROOT / ".github" / "workflows" / "wolfi-runtime-evaluation.yml").read_text(
        encoding="utf-8"
    )
    assert 'name: Enforce canonical Wolfi security policy' in workflow
    gate = workflow.split(
        'name: Enforce canonical Wolfi security policy', 1
    )[1].split('      - name: Upload comparative Trivy reports and SBOMs', 1)[0]
    assert "trivy-wolfi.json" in gate
    assert "trivy-wolfi-nexus.json" in gate
    assert "trivy-debian" not in gate
    assert "CRITICAL" in gate and "HIGH" in gate
    assert 'get("Secrets"' in gate
    assert "raise SystemExit" in gate
    assert "if: success()" in workflow


def test_codecov_upload_is_token_gated_and_not_silently_ignored():
    workflow = (ROOT / ".github" / "workflows" / "shadow313-ci.yml").read_text(
        encoding="utf-8"
    )
    section = workflow.split(
        "      - name: Check Codecov token availability", 1
    )[1].split("# ── Security Self-Scan", 1)[0]
    assert "CODECOV_TOKEN: ${{ secrets.CODECOV_TOKEN }}" in section
    assert "available=true" in section
    assert "available=false" in section
    assert "CODECOV_TOKEN is not configured; coverage upload is skipped." in section
    upload = section.split("      - name: Upload coverage", 1)[1]
    assert "steps.codecov-token.outputs.available == 'true'" in upload
    assert "token: ${{ secrets.CODECOV_TOKEN }}" in upload
    assert "continue-on-error: true" not in section
