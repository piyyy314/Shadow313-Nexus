from __future__ import annotations

import ast

from scripts.repository_completeness_audit import (
    AUTH_HINT_RE,
    DEFAULT_SOURCE_ROOTS,
    AuditState,
    route_has_auth_hint,
    scan_packaging,
    scan_text,
)


def test_route_auth_hint_is_scoped_to_each_function():
    source = """
@app.get("/public")
def public_route():
    return {"ok": True}

@app.get("/private")
def private_route(user=Depends(get_user)):
    return {"ok": True}
"""
    tree = ast.parse(source)
    routes = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
    lines = source.splitlines()

    assert route_has_auth_hint(routes[0], lines) is False
    assert route_has_auth_hint(routes[1], lines) is True


def test_continue_on_error_is_a_review_warning_not_automatic_failure(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "example.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("jobs:\n  scan:\n    continue-on-error: true\n", encoding="utf-8")
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [workflow]

    scan_text(state)

    ci_findings = [finding for finding in state.findings if finding.category == "ci"]
    assert ci_findings
    assert all(finding.severity == "WARN" for finding in ci_findings)


def test_enforced_continue_on_error_is_not_reported_as_fail_open(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "enforced.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "jobs:\n"
        "  scan:\n"
        "    steps:\n"
        "      - name: Run scanner\n"
        "        id: scanner\n"
        "        continue-on-error: true\n"
        "        run: scanner\n"
        "      - name: Enforce scanner result\n"
        "        if: always()\n"
        "        env:\n"
        "          SCAN_OUTCOME: ${{ steps.scanner.outcome }}\n"
        "        run: test \"$SCAN_OUTCOME\" = success\n",
        encoding="utf-8",
    )
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [workflow]

    scan_text(state)

    assert not [finding for finding in state.findings if finding.category == "ci"]


def test_cleanup_commands_with_or_true_are_not_fail_open(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "cleanup.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "jobs:\n"
        "  cleanup:\n"
        "    steps:\n"
        "      - name: Stop API server\n"
        "        run: kill \"$PID\" 2>/dev/null || true\n"
        "      - name: Cleanup Docker service\n"
        "        run: docker rm -f test-service 2>/dev/null || true\n",
        encoding="utf-8",
    )
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [workflow]

    scan_text(state)

    assert not [finding for finding in state.findings if finding.category == "ci"]


def test_non_cleanup_or_true_command_remains_a_review_warning(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "validation.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "jobs:\n"
        "  validate:\n"
        "    steps:\n"
        "      - name: Run tests\n"
        "        run: pytest || true\n",
        encoding="utf-8",
    )
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [workflow]

    scan_text(state)

    ci_findings = [finding for finding in state.findings if finding.category == "ci"]
    assert len(ci_findings) == 1
    assert ci_findings[0].severity == "WARN"


def test_marker_audit_ignores_technical_stub_terms_but_keeps_placeholders(tmp_path):
    source = tmp_path / "shadow313" / "detector.py"
    source.parent.mkdir(parents=True)
    source.write_text(
        "STUB_PATTERN = 0x90\n"
        "stub = bytes([0x4C, 0x8B, 0xD1])\n"
        "# Detect syscall stub bytes in executable memory.\n"
        "# " + "ST" + "UB: replace with a complete implementation.\n"
        "# Full " + "stub " + "implementation pending validation.\n",
        encoding="utf-8",
    )
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [source]

    scan_text(state)

    marker_findings = [
        finding for finding in state.findings if finding.category == "markers"
    ]
    assert len(marker_findings) == 2
    assert all(finding.severity == "WARN" for finding in marker_findings)

def test_audit_source_roots_cover_scripts_and_operational_subsystems():
    assert {"scripts", "tools", "ghost-watch-terminal", "migrations", "infra", "ollama"} <= set(
        DEFAULT_SOURCE_ROOTS
    )


def test_packaging_audit_reports_missing_python_lock_and_coverage_floor(tmp_path):
    (tmp_path / "pyproject.toml").write_text("[project]\nname = 'sample'\n", encoding="utf-8")
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")

    scan_packaging(state)

    messages = {finding.message for finding in state.findings}
    assert "No Python dependency lockfile found" in messages
    assert "No minimum coverage threshold is configured" in messages


def test_enforced_isolated_wheel_smoke_satisfies_sys_path_conftest_warning(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[project]\\nname = 'sample'\\n[project.scripts]\\nsample = 'sample:main'\\n"
        "[tool.coverage.report]\\nfail_under = 70\\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.lock").write_text("", encoding="utf-8")
    conftest = tmp_path / "conftest.py"
    conftest.write_text("import sys\\nsys.path.insert(0, '.')\\n", encoding="utf-8")
    wheel_smoke = tmp_path / "tests" / "packaging" / "wheel_smoke.py"
    wheel_smoke.parent.mkdir(parents=True)
    wheel_smoke.write_text(
        '"""Executed outside the source checkout."""\\n', encoding="utf-8"
    )
    workflow = tmp_path / ".github" / "workflows" / "release.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "jobs:\\n  release:\\n    steps:\\n"
        "      - run: python tests/packaging/wheel_smoke.py\\n",
        encoding="utf-8",
    )
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [tmp_path / "pyproject.toml", conftest, wheel_smoke, workflow]

    scan_packaging(state)

    assert not [
        finding
        for finding in state.findings
        if "conftest.py modifies sys.path" in finding.message
    ]


def test_sys_path_conftest_without_isolated_wheel_test_remains_a_warning(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[project]\\nname = 'sample'\\n[project.scripts]\\nsample = 'sample:main'\\n"
        "[tool.coverage.report]\\nfail_under = 70\\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.lock").write_text("", encoding="utf-8")
    conftest = tmp_path / "conftest.py"
    conftest.write_text("import sys\\nsys.path.insert(0, '.')\\n", encoding="utf-8")
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [tmp_path / "pyproject.toml", conftest]

    scan_packaging(state)

    assert any(
        finding.message
        == "Root conftest.py modifies sys.path without an enforced isolated-wheel test"
        for finding in state.findings
    )


def test_auth_hint_regex_is_compiled():
    assert AUTH_HINT_RE.search("Depends(get_user)")


def test_secret_audit_warns_for_test_fixtures_but_fails_production_literals(tmp_path):
    fixture = tmp_path / "tests" / "unit" / "test_auth.py"
    production = tmp_path / "shadow313" / "auth.py"
    fixture.parent.mkdir(parents=True)
    production.parent.mkdir(parents=True)
    fixture_line = "api_" + "key = " + repr("fixture-" + "secret-value")
    production_line = "api_" + "key = " + repr("production-" + "secret-value")
    fixture.write_text(fixture_line + "\n", encoding="utf-8")
    production.write_text(production_line + "\n", encoding="utf-8")
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [fixture, production]

    scan_text(state)

    findings = {
        finding.path: finding for finding in state.findings if finding.category == "secrets"
    }
    assert findings["tests/unit/test_auth.py"].severity == "WARN"
    assert findings["shadow313/auth.py"].severity == "FAIL"


def test_audit_does_not_flag_ephemeral_workflow_credentials(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "validate.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "API_KEY=\"$(python -c 'import secrets; print(secrets.token_urlsafe(48))')\"\n"
        'POSTGRES_PASSWORD="$(openssl rand -hex 32)"\n',
        encoding="utf-8",
    )
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [workflow]

    scan_text(state)

    assert not [finding for finding in state.findings if finding.category == "secrets"]
