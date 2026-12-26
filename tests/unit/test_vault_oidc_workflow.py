"""Regression tests for Vault OIDC and database rotation workflow."""

import json
from pathlib import Path

from shadow313.quantum_platform.vault_rotation import rotate_api_key_document

ROOT = Path(__file__).resolve().parents[2]


def _rotation_request_block(workflow: str) -> str:
    return workflow.split(
        "- name: Rotate the configured Vault database role", 1
    )[1].split("- name: Rotate Shadow313 API keys", 1)[0]


def _rotation_request_controls(block: str) -> dict[str, bool]:
    return {
        "https": 'if parsed.scheme != "https" or not parsed.hostname:' in block,
        "no_redirect": (
            "class _NoRedirectHandler" in block
            and "build_opener(_NoRedirectHandler()).open(request, timeout=15)" in block
        ),
        "accepted_statuses": "response.status not in (200, 204)" in block,
    }


def test_vault_workflow_uses_oidc_without_static_token_fallback():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    assert "id-token: write" in workflow
    action_blocks = [
        block.split("\n      - ", 1)[0]
        for block in workflow.split("uses: hashicorp/vault-action@")[1:]
    ]
    assert len(action_blocks) == 3
    for block in action_blocks:
        assert "method: jwt" in block
        assert "role: ${{ vars.VAULT_ROLE }}" in block
        assert "jwtGithubAudience: https://github.com/piyyy313" in block
        assert "token:" not in block
        assert "token_file:" not in block
    assert "exportToken: true" in workflow
    assert "secrets.SHADOW313_API_KEY" not in workflow
    assert "GitHub Secrets fallback" not in workflow


def test_vault_rotation_is_scheduled_and_restricted_to_database_endpoints():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    assert 'cron: "17 2 * * *"' in workflow
    assert "database/rotate-root/*|database/rotate-role/*" in workflow
    assert "VAULT_ROTATION_PATH" in workflow
    assert "X-Vault-Token" in workflow
    assert "No static Vault token" in workflow


def test_rotation_request_rejects_redirects_and_non_https():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    block = _rotation_request_block(workflow)
    controls = _rotation_request_controls(block)
    assert controls == {
        "https": True,
        "no_redirect": True,
        "accepted_statuses": True,
    }
    assert "timeout=15" in block
    for marker, control in (
        ('if parsed.scheme != "https" or not parsed.hostname:', "https"),
        ("class _NoRedirectHandler", "no_redirect"),
        ("response.status not in (200, 204)", "accepted_statuses"),
    ):
        mutated_block = block.replace(marker, "", 1)
        assert not _rotation_request_controls(mutated_block)[control]


def test_vault_api_key_rotation_is_scoped_to_shadow313_owned_keys():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    script = (ROOT / "scripts/rotate_vault_api_keys.py").read_text(encoding="utf-8")
    rotation = (ROOT / "shadow313/quantum_platform/vault_rotation.py").read_text(encoding="utf-8")

    assert "secret/data/shadow313/" in script
    assert 'not re.fullmatch(r"[A-Za-z0-9._/-]+", path)' in script
    assert "rotate_api_key_document(" in script
    assert "token_urlsafe(48)" in rotation
    assert "VAULT_API_KEYS_PATH" in workflow
    assert "scripts/rotate_vault_api_keys.py" in workflow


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


def test_vault_workflow_fails_when_rotation_target_is_missing_or_malformed():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    validate_job = workflow.split("  validate:", 1)[1].split("  rotate:", 1)[0]
    validation_step = validate_job.split(
        "- name: Require Vault federation configuration", 1
    )[1].split("- name: Authenticate to HashiCorp Vault", 1)[0]
    assert "vars.VAULT_ADDR != '' && vars.VAULT_ROLE != ''" in validate_job
    assert "(vars.VAULT_ROTATION_PATH == '' || vars.VAULT_DB_ROLE != '')" not in validate_job
    assert "Configure VAULT_ROTATION_PATH or VAULT_API_KEYS_PATH" in validation_step
    assert "VAULT_DB_ROLE is required when database rotation is enabled" in validation_step
    assert (
        're.fullmatch(r"database/rotate-(?:root|role)/[A-Za-z0-9._-]+", rotation_path)'
        in validation_step
    )


def test_vault_clients_reject_redirects_before_sending_vault_tokens():
    provider = (
        ROOT / "shadow313/quantum_platform/vault.py"
    ).read_text(encoding="utf-8")
    rotation = (
        ROOT / "scripts/rotate_vault_api_keys.py"
    ).read_text(encoding="utf-8")
    for source in (provider, rotation):
        assert "HTTPRedirectHandler" in source
        assert "build_opener(_NoRedirectHandler()).open(" in source
        assert "urlopen(" not in source


def test_repeated_api_key_rotation_does_not_extend_existing_overlap():
    initial_key = "o" * 48
    second_key = "n" * 48
    third_key = "t" * 48
    initial = {
        "API_KEYS_JSON": json.dumps(
            {"keys": [{"value": initial_key, "expires_at": None}]}
        )
    }
    first, _ = rotate_api_key_document(
        initial, now=1000, overlap_seconds=600, new_key=second_key
    )
    second, _ = rotate_api_key_document(
        first, now=1100, overlap_seconds=600, new_key=third_key
    )
    keys = json.loads(second["API_KEYS_JSON"])["keys"]
    original = next(item for item in keys if item["value"] == initial_key)
    assert original["expires_at"] == 1600.0


def test_vault_workflow_does_not_create_a_second_release_publisher():
    workflow = (ROOT / ".github/workflows/vault-secrets.yml").read_text(encoding="utf-8")
    assert "publish-pypi-oidc" not in workflow
    assert "release:" not in workflow
    central_ci = (ROOT / ".github/workflows/shadow313-ci.yml").read_text(encoding="utf-8")
    assert "publish-pypi:" in central_ci
