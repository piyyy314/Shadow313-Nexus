from __future__ import annotations

import ast
import hashlib
import json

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


def test_auth_hint_regex_is_compiled():
    assert AUTH_HINT_RE.search("Depends(get_user)")


def _secret_findings(tmp_path, relative_path: str, line: str):
    target = tmp_path / relative_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(line + "\n", encoding="utf-8")
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [target]
    scan_text(state)
    return [finding for finding in state.findings if finding.category == "secrets"]


def test_secret_audit_recognizes_exact_runtime_generated_values():
    from scripts.repository_completeness_audit import is_secret_candidate

    assert not is_secret_candidate("workflow.yml", "API_KEY", "$(openssl rand -hex 32)")
    assert not is_secret_candidate("workflow.yml", "API_KEY", "${{ secrets.API_KEY }}")
    assert not is_secret_candidate("workflow.yml", "API_KEY", "${API_KEY}")


def test_secret_audit_ignores_shell_comments_and_multiline_message_examples():
    from scripts.repository_completeness_audit import secret_assignment_matches

    comment = "# export " + "HETZNER_API_TOKEN=" + repr("placeholder-token")
    first_line = (
        '[[ -z "$' + '{HETZNER_API_TOKEN:-}" ]] && err "Set HETZNER_API_TOKEN first:'
    )
    second_line = (
        "  export "
        + "HETZNER_API_TOKEN="
        + repr("placeholder-token")
        + '"'
    )
    active = "export " + "HETZNER_API_TOKEN=" + repr("fixture-secret-value")

    assert secret_assignment_matches("infra/hetzner/create_vps.sh", comment) == ([], None)
    first_matches, quote_state = secret_assignment_matches(
        "infra/hetzner/create_vps.sh", first_line
    )
    second_matches, quote_state = secret_assignment_matches(
        "infra/hetzner/create_vps.sh", second_line, quote_state
    )
    active_matches, _ = secret_assignment_matches("infra/hetzner/create_vps.sh", active)

    assert first_matches == []
    assert second_matches == []
    assert active_matches


def test_secret_audit_does_not_exempt_ci_prefixed_credentials(tmp_path):
    findings = _secret_findings(
        tmp_path,
        "scripts/generated_config.py",
        'api_key = "ci_liveCredentialValue2026"',
    )
    assert len(findings) == 1


def test_secret_audit_allows_exact_enum_identifier_labels(tmp_path):
    for key, value in (("API_KEY", "API_KEY"), ("PRIVATE_KEY", "PRIVATE_KEY")):
        findings = _secret_findings(
            tmp_path,
            "shadow313_sdk/models.py",
            f'{key} = "{value}"',
        )
        assert findings == []


def test_secret_audit_does_not_exempt_your_prefixed_credentials(tmp_path):
    value = "your" + "-credential-value-2026"
    findings = _secret_findings(
        tmp_path,
        "config/settings.py",
        "api_key = " + repr(value),
    )
    assert len(findings) == 1


def test_secret_audit_does_not_exempt_short_tokens(tmp_path):
    findings = _secret_findings(
        tmp_path,
        "config/settings.py",
        'token = "test-token-1234"  # Deliberately low-entropy, non-credential fixture.',
    )
    assert len(findings) == 1


def test_generator_on_same_line_does_not_exempt_literal_secret(tmp_path):
    findings = _secret_findings(
        tmp_path,
        "config/settings.py",
        'password = "literal-credential-value"; nonce = secrets.token_hex(32)',
    )
    assert len(findings) == 1


def test_placeholder_looking_credential_is_still_a_finding(tmp_path):
    line = "api_key = " + repr("placeholder")
    findings = _secret_findings(
        tmp_path,
        "tests/fixtures/settings.py",
        line,
    )
    assert len(findings) == 1


def test_audit_accepts_only_exact_path_and_line_fingerprints(tmp_path):
    line = "api_key = " + repr("synthetic-fixture-value")
    digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
    approvals = tmp_path / "scripts" / "secret-fixtures.json"
    approvals.parent.mkdir(parents=True)
    approvals.write_text(
        json.dumps({"tests/fixtures/settings.py": [digest]}),
        encoding="utf-8",
    )

    approved = tmp_path / "tests" / "fixtures" / "settings.py"
    approved.parent.mkdir(parents=True)
    approved.write_text(line + "\n", encoding="utf-8")
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [approved]
    scan_text(state)
    assert not [finding for finding in state.findings if finding.category == "secrets"]

    copied = tmp_path / "tests" / "other.py"
    copied.write_text(line + "\n", encoding="utf-8")
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [copied]
    scan_text(state)
    assert len([finding for finding in state.findings if finding.category == "secrets"]) == 1
 + '{HETZNER_API_TOKEN:-}" ]] && err "Set HETZNER_API_TOKEN first: export '
        + "HETZNER_API_TOKEN="
        + repr("placeholder-token")
        + '"'
    )
    active = "export " + "HETZNER_API_TOKEN=" + repr("fixture-secret-value")

    assert secret_assignment_matches("infra/hetzner/create_vps.sh", comment) == []
    assert secret_assignment_matches("infra/hetzner/create_vps.sh", message) == []
    assert secret_assignment_matches("infra/hetzner/create_vps.sh", active)


def test_secret_audit_does_not_exempt_test_directory_credentials(tmp_path):
    findings = _secret_findings(
        tmp_path,
        "tests/fixtures/settings.py",
        'database_password = "prod-db-password-2026"',
    )
    assert len(findings) == 1


def test_secret_audit_does_not_exempt_ci_prefixed_credentials(tmp_path):
    findings = _secret_findings(
        tmp_path,
        "scripts/generated_config.py",
        'api_key = "ci_liveCredentialValue2026"',
    )
    assert len(findings) == 1


def test_secret_audit_allows_exact_enum_identifier_labels(tmp_path):
    for key, value in (("API_KEY", "API_KEY"), ("PRIVATE_KEY", "PRIVATE_KEY")):
        findings = _secret_findings(
            tmp_path,
            "shadow313_sdk/models.py",
            f'{key} = "{value}"',
        )
        assert findings == []


def test_secret_audit_does_not_exempt_your_prefixed_credentials(tmp_path):
    value = "your" + "-credential-value-2026"
    findings = _secret_findings(
        tmp_path,
        "config/settings.py",
        "api_key = " + repr(value),
    )
    assert len(findings) == 1


def test_secret_audit_does_not_exempt_short_tokens(tmp_path):
    findings = _secret_findings(
        tmp_path,
        "config/settings.py",
        'token = "test-token-1234"  # Deliberately low-entropy, non-credential fixture.',
    )
    assert len(findings) == 1


def test_generator_on_same_line_does_not_exempt_literal_secret(tmp_path):
    findings = _secret_findings(
        tmp_path,
        "config/settings.py",
        'password = "literal-credential-value"; nonce = secrets.token_hex(32)',
    )
    assert len(findings) == 1


def test_placeholder_looking_credential_is_still_a_finding(tmp_path):
    line = "api_key = " + repr("placeholder")
    findings = _secret_findings(
        tmp_path,
        "tests/fixtures/settings.py",
        line,
    )
    assert len(findings) == 1


def test_audit_accepts_only_exact_path_and_line_fingerprints(tmp_path):
    line = "api_key = " + repr("synthetic-fixture-value")
    digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
    approvals = tmp_path / "scripts" / "secret-fixtures.json"
    approvals.parent.mkdir(parents=True)
    approvals.write_text(
        json.dumps({"tests/fixtures/settings.py": [digest]}),
        encoding="utf-8",
    )

    approved = tmp_path / "tests" / "fixtures" / "settings.py"
    approved.parent.mkdir(parents=True)
    approved.write_text(line + "\n", encoding="utf-8")
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [approved]
    scan_text(state)
    assert not [finding for finding in state.findings if finding.category == "secrets"]

    copied = tmp_path / "tests" / "other.py"
    copied.write_text(line + "\n", encoding="utf-8")
    state = AuditState(root=tmp_path, out=tmp_path / "audit-results")
    state.files = [copied]
    scan_text(state)
    assert len([finding for finding in state.findings if finding.category == "secrets"]) == 1
