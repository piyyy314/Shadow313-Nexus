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
    assert "provider-specific rotation integrations" in documentation
    assert "consumer reload" in documentation
