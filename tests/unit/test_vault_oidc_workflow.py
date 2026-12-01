"""Regression tests for Vault OIDC and database rotation workflow."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_vault_workflow_uses_oidc_without_static_token_fallback():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    assert "id-token: write" in workflow
    assert "method: jwt" in workflow
    assert "role: ${{ vars.VAULT_ROLE }}" in workflow
    assert "exportToken: true" in workflow
    assert "secrets.SHADOW313_API_KEY" not in workflow
    assert "GitHub Secrets fallback" not in workflow
    assert "VAULT_TOKEN" not in workflow.split("run: |", 1)[0]


def test_vault_rotation_is_scheduled_and_restricted_to_database_endpoints():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    assert 'cron: "17 2 * * *"' in workflow
    assert "database/rotate-root/*|database/rotate-role/*" in workflow
    assert "VAULT_ROTATION_PATH" in workflow
    assert "https" in workflow
    assert "X-Vault-Token" in workflow
    assert "No static Vault token" in workflow


def test_vault_workflow_does_not_claim_to_rotate_arbitrary_api_keys():
    documentation = (
        ROOT / "docs/operations/VAULT_OIDC_ROTATION.md"
    ).read_text(encoding="utf-8")
    normalized = " ".join(documentation.split())
    assert "does not claim to rotate arbitrary third-party API keys" in normalized
    assert "provider-specific rotation integrations" in normalized
    assert "consumer reload" in normalized


def test_shadow313_api_key_rotation_uses_vault_and_bounded_overlap():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    rotation = (ROOT / "scripts/rotate_vault_api_keys.py").read_text(encoding="utf-8")
    assert "VAULT_API_KEYS_PATH" in workflow
    assert "VAULT_API_KEY_OVERLAP_SECONDS" in workflow
    assert "scripts/rotate_vault_api_keys.py" in workflow
    assert 'PYTHONPATH="$GITHUB_WORKSPACE"' in workflow
    assert "token_urlsafe(48)" in (
        ROOT / "shadow313/quantum_platform/vault_rotation.py"
    ).read_text(encoding="utf-8")
    assert "print(generated_key)" not in rotation
    assert "secret/data/shadow313/" in rotation


def test_runtime_api_key_provider_supports_live_vault_reload():
    source = (
        ROOT / "shadow313/quantum_platform/vault.py"
    ).read_text(encoding="utf-8")
    assert "create_vault_api_key_provider" in source
    assert "provider.read_secret(path, field)" in source
    assert "api_key_provider" in (
        ROOT / "shadow313/quantum_platform/api.py"
    ).read_text(encoding="utf-8")


def test_vault_rotation_jobs_skip_until_oidc_and_target_are_configured():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    assert "vars.VAULT_ADDR != ''" in workflow
    assert "vars.VAULT_ROLE != ''" in workflow
    assert "vars.VAULT_API_KEYS_PATH != ''" in workflow
    assert "needs.validate.result == 'success'" in workflow
    assert "vars.VAULT_DB_ROLE != ''" in workflow
