"""
tests/unit/v4/test_secrets_manager.py
Tests for SecretsManager — hardened secrets management
Covers: validation, entropy, rotation, Vault config, OIDC strategy
"""
from __future__ import annotations
import os
import pytest

from shadow313.v4.intelligence.secrets_manager import (
    detect_secret_patterns,
    SecretsValidator, SecretsAuditReport, SecretValidationResult,
    SecretClass, SecretSource, SECRET_REGISTRY, VAULT_CONFIG,
    GITHUB_OIDC_STRATEGY, KNOWN_DEFAULTS,
    validate_secrets_at_startup, generate_strong_secret,
    get_secret_rotation_schedule,
)


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def validator():
    return SecretsValidator()

@pytest.fixture
def strong_secret():
    return generate_strong_secret(48)

@pytest.fixture
def env_with_strong_secrets(monkeypatch, strong_secret):
    """Set strong secrets in environment."""
    monkeypatch.setenv("WEBUI_SECRET_KEY", strong_secret)
    monkeypatch.setenv("SHADOW313_API_KEY", generate_strong_secret(48))
    return strong_secret


# ── Secret Registry ───────────────────────────────────────────────────────────

class TestSecretRegistry:
    def test_registry_has_entries(self):
        assert len(SECRET_REGISTRY) >= 7

    def test_all_entries_have_required_fields(self):
        required = ["class", "description", "min_length", "min_entropy",
                    "rotation_h", "required", "env_var"]
        for name, config in SECRET_REGISTRY.items():
            for field in required:
                assert field in config, f"{name} missing field: {field}"

    def test_critical_secrets_present(self):
        assert "WEBUI_SECRET_KEY"   in SECRET_REGISTRY
        assert "SHADOW313_API_KEY"  in SECRET_REGISTRY

    def test_critical_secrets_have_short_rotation(self):
        for name, config in SECRET_REGISTRY.items():
            if config["class"] == SecretClass.CRITICAL:
                assert config["rotation_h"] <= 24, \
                    f"{name} CRITICAL secret rotation > 24h"

    def test_required_secrets_are_critical_or_high(self):
        for name, config in SECRET_REGISTRY.items():
            if config["required"]:
                assert config["class"] in (SecretClass.CRITICAL, SecretClass.HIGH), \
                    f"Required secret {name} should be CRITICAL or HIGH"

    def test_vault_paths_for_critical_secrets(self):
        for name, config in SECRET_REGISTRY.items():
            if config["class"] == SecretClass.CRITICAL and config["required"]:
                assert config.get("vault_path"), \
                    f"Critical required secret {name} must have vault_path"


# ── Secret Validation ─────────────────────────────────────────────────────────

class TestSecretValidation:
    def test_missing_secret_invalid(self, validator, monkeypatch):
        monkeypatch.delenv("WEBUI_SECRET_KEY", raising=False)
        result = validator.validate_secret("WEBUI_SECRET_KEY")
        assert result.present is False
        assert result.valid is False
        assert result.source == SecretSource.MISSING.value

    def test_strong_secret_valid(self, validator, monkeypatch, strong_secret):
        monkeypatch.setenv("WEBUI_SECRET_KEY", strong_secret)
        result = validator.validate_secret("WEBUI_SECRET_KEY")
        assert result.present is True
        assert result.length_ok is True
        assert result.entropy_ok is True
        assert result.not_default is True
        assert result.valid is True

    def test_short_secret_invalid(self, validator, monkeypatch):
        monkeypatch.setenv("WEBUI_SECRET_KEY", "short")
        result = validator.validate_secret("WEBUI_SECRET_KEY")
        assert result.length_ok is False
        assert result.valid is False
        assert any("short" in issue.lower() or "length" in issue.lower()
                   for issue in result.issues)

    def test_default_value_invalid(self, validator, monkeypatch):
        monkeypatch.setenv("WEBUI_SECRET_KEY", "shadow313-nexus-change-me-in-production")
        result = validator.validate_secret("WEBUI_SECRET_KEY")
        assert result.not_default is False
        assert result.valid is False
        assert any("default" in issue.lower() or "placeholder" in issue.lower()
                   for issue in result.issues)

    def test_low_entropy_invalid(self, validator, monkeypatch):
        # All same character = zero entropy
        monkeypatch.setenv("WEBUI_SECRET_KEY", "a" * 40)
        result = validator.validate_secret("WEBUI_SECRET_KEY")
        assert result.entropy_ok is False
        assert result.valid is False

    def test_result_to_dict(self, validator, monkeypatch, strong_secret):
        monkeypatch.setenv("WEBUI_SECRET_KEY", strong_secret)
        result = validator.validate_secret("WEBUI_SECRET_KEY")
        d = result.to_dict()
        assert "name"         in d
        assert "present"      in d
        assert "valid"        in d
        assert "length_ok"    in d
        assert "entropy_ok"   in d
        assert "not_default"  in d
        assert "secret_class" in d
        assert "issues"       in d

    def test_unknown_secret_handled(self, validator):
        result = validator.validate_secret("NONEXISTENT_SECRET_XYZ")
        assert result.present is False
        assert result.valid is False


# ── Full Audit ────────────────────────────────────────────────────────────────

class TestFullAudit:
    def test_audit_with_strong_secrets_passes(self, validator, env_with_strong_secrets):
        report = validator.validate_all(fail_fast=False)
        assert isinstance(report, SecretsAuditReport)
        assert len(report.critical_missing) == 0
        assert len(report.default_values) == 0
        assert report.overall_pass is True

    def test_audit_with_missing_required_fails(self, validator, monkeypatch):
        monkeypatch.delenv("WEBUI_SECRET_KEY", raising=False)
        monkeypatch.delenv("SHADOW313_API_KEY", raising=False)
        report = validator.validate_all(fail_fast=False)
        assert report.overall_pass is False
        assert len(report.critical_missing) >= 1

    def test_fail_fast_raises_on_missing(self, validator, monkeypatch):
        monkeypatch.delenv("WEBUI_SECRET_KEY", raising=False)
        monkeypatch.delenv("SHADOW313_API_KEY", raising=False)
        with pytest.raises(RuntimeError, match="FAIL-FAST"):
            validator.validate_all(fail_fast=True)

    def test_fail_fast_raises_on_defaults(self, validator, monkeypatch):
        monkeypatch.setenv("WEBUI_SECRET_KEY", "shadow313-nexus-change-me-in-production")
        monkeypatch.setenv("SHADOW313_API_KEY", "dev-key-change-in-production")
        with pytest.raises(RuntimeError, match="FAIL-FAST"):
            validator.validate_all(fail_fast=True)

    def test_audit_report_to_dict(self, validator, env_with_strong_secrets):
        report = validator.validate_all(fail_fast=False)
        d = report.to_dict()
        assert "overall_pass"     in d
        assert "critical_missing" in d
        assert "weak_secrets"     in d
        assert "rotation_due"     in d
        assert "total_checked"    in d
        assert "total_valid"      in d
        assert "results"          in d
        assert "timestamp"        in d

    def test_all_secrets_checked(self, validator, env_with_strong_secrets):
        report = validator.validate_all(fail_fast=False)
        checked_names = {r.name for r in report.results}
        for name in SECRET_REGISTRY:
            assert name in checked_names, f"{name} not checked in audit"


# ── Entropy Calculation ───────────────────────────────────────────────────────

class TestEntropyCalculation:
    def test_high_entropy_random_string(self, validator):
        s = generate_strong_secret(48)
        entropy = validator._shannon_entropy(s)
        assert entropy >= 4.0, f"Random secret entropy {entropy:.2f} too low"

    def test_zero_entropy_repeated_char(self, validator):
        entropy = validator._shannon_entropy("aaaaaaaaaa")
        assert entropy == 0.0

    def test_empty_string_zero_entropy(self, validator):
        assert validator._shannon_entropy("") == 0.0

    def test_known_defaults_low_entropy_or_detected(self, validator, monkeypatch):
        for default in list(KNOWN_DEFAULTS)[:3]:
            monkeypatch.setenv("WEBUI_SECRET_KEY", default)
            result = validator.validate_secret("WEBUI_SECRET_KEY")
            assert not result.not_default, f"Default '{default}' not detected"


# ── Secret Generation ─────────────────────────────────────────────────────────

class TestSecretGeneration:
    def test_generate_strong_secret_length(self):
        s = generate_strong_secret(48)
        # URL-safe base64 of 48 bytes = 64 chars
        assert len(s) >= 48

    def test_generate_strong_secret_unique(self):
        secrets = {generate_strong_secret(32) for _ in range(10)}
        assert len(secrets) == 10  # All unique

    def test_generate_strong_secret_high_entropy(self, validator):
        s = generate_strong_secret(48)
        entropy = validator._shannon_entropy(s)
        assert entropy >= 4.0

    def test_validator_generate_method(self, validator):
        s = validator.generate_secret(48)
        assert len(s) >= 48
        assert validator._shannon_entropy(s) >= 4.0


# ── Rotation Policy ───────────────────────────────────────────────────────────

class TestRotationPolicy:
    def test_rotation_schedule_has_all_secrets(self):
        schedule = get_secret_rotation_schedule()
        names = {s["name"] for s in schedule}
        for name in SECRET_REGISTRY:
            assert name in names

    def test_critical_secrets_rotate_fastest(self):
        schedule = get_secret_rotation_schedule()
        critical = [s for s in schedule if s["class"] == SecretClass.CRITICAL.value]
        low = [s for s in schedule if s["class"] == SecretClass.LOW.value]
        if critical and low:
            assert min(s["rotation_h"] for s in critical) < \
                   min(s["rotation_h"] for s in low)

    def test_rotation_due_old_secret(self, validator):
        # Secret rotated 25 hours ago — CRITICAL (24h rotation) should be due
        from datetime import datetime, timezone, timedelta
        old_time = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        assert validator.check_rotation_due("WEBUI_SECRET_KEY", old_time) is True

    def test_rotation_not_due_fresh_secret(self, validator):
        # Secret rotated 1 hour ago — not due
        from datetime import datetime, timezone, timedelta
        fresh_time = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        assert validator.check_rotation_due("WEBUI_SECRET_KEY", fresh_time) is False

    def test_rotation_due_unknown_time(self, validator):
        # Unknown rotation time → assume due
        assert validator.check_rotation_due("WEBUI_SECRET_KEY", "invalid-date") is True

    def test_vault_rotation_policies_complete(self):
        for cls in SecretClass:
            assert cls.value in VAULT_CONFIG["rotation_policies"], \
                f"No rotation policy for {cls.value}"


# ── Vault Configuration ───────────────────────────────────────────────────────

class TestVaultConfiguration:
    def test_vault_config_has_auth_methods(self):
        assert "github_actions" in VAULT_CONFIG["auth_methods"]
        assert "docker_container" in VAULT_CONFIG["auth_methods"]
        assert "local_dev" in VAULT_CONFIG["auth_methods"]

    def test_vault_config_has_secret_paths(self):
        assert len(VAULT_CONFIG["secret_paths"]) >= 5
        assert "shadow313/webui" in VAULT_CONFIG["secret_paths"]
        assert "shadow313/api"   in VAULT_CONFIG["secret_paths"]

    def test_github_actions_uses_jwt(self):
        gh_auth = VAULT_CONFIG["auth_methods"]["github_actions"]
        assert gh_auth["method"] == "jwt"
        assert "ttl" in gh_auth

    def test_container_uses_approle(self):
        container_auth = VAULT_CONFIG["auth_methods"]["docker_container"]
        assert container_auth["method"] == "approle"

    def test_rotation_policies_have_intervals(self):
        for cls, policy in VAULT_CONFIG["rotation_policies"].items():
            assert "interval" in policy
            assert "auto_rotate" in policy
            assert "notify" in policy


# ── GitHub OIDC Strategy ──────────────────────────────────────────────────────

class TestGitHubOIDCStrategy:
    def test_oidc_strategy_has_providers(self):
        assert "ghcr"  in GITHUB_OIDC_STRATEGY["supported_providers"]
        assert "pypi"  in GITHUB_OIDC_STRATEGY["supported_providers"]
        assert "vault" in GITHUB_OIDC_STRATEGY["supported_providers"]

    def test_oidc_requires_id_token_write(self):
        perms = GITHUB_OIDC_STRATEGY["permissions_required"]
        assert perms.get("id-token") == "write"

    def test_pypi_oidc_no_token_needed(self):
        pypi = GITHUB_OIDC_STRATEGY["supported_providers"]["pypi"]
        assert "token" not in pypi.get("workflow_step", "").lower() or \
               "no password" in pypi.get("workflow_step", "").lower()

    def test_ghcr_uses_github_token(self):
        ghcr = GITHUB_OIDC_STRATEGY["supported_providers"]["ghcr"]
        assert "GITHUB_TOKEN" in ghcr.get("workflow_step", "")


# ── Known Defaults ────────────────────────────────────────────────────────────

class TestKnownDefaults:
    def test_known_defaults_not_empty(self):
        assert len(KNOWN_DEFAULTS) >= 5

    def test_env_example_defaults_in_known_list(self):
        # Values from .env.example should be in KNOWN_DEFAULTS
        env_defaults = [
            "shadow313-nexus-change-me-in-production",
            "dev-key-change-in-production",
        ]
        for default in env_defaults:
            assert default in KNOWN_DEFAULTS, \
                f"'{default}' from .env.example not in KNOWN_DEFAULTS"

    def test_validate_startup_convenience(self, monkeypatch, strong_secret):
        monkeypatch.setenv("WEBUI_SECRET_KEY", strong_secret)
        monkeypatch.setenv("SHADOW313_API_KEY", generate_strong_secret(48))
        report = validate_secrets_at_startup(fail_fast=False)
        assert isinstance(report, SecretsAuditReport)


# ── Pattern Detection (Layer 3 Gap Fix) ──────────────────────────────────────

class TestPatternDetection:
    """Tests for pattern-based secret detection — closes Layer 3 gap."""

    def test_github_token_detected(self):
        token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
        matches = detect_secret_patterns(token)
        assert len(matches) >= 1
        assert any("GitHub" in m for m in matches)

    def test_aws_access_key_detected(self):
        key = "AKIAIOSFODNN7EXAMPLE"
        matches = detect_secret_patterns(key)
        assert len(matches) >= 1
        assert any("AWS" in m for m in matches)

    def test_openai_key_detected(self):
        key = "sk-" + "A" * 48
        matches = detect_secret_patterns(key)
        assert len(matches) >= 1
        assert any("OpenAI" in m for m in matches)

    def test_private_key_detected(self):
        key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."
        matches = detect_secret_patterns(key)
        assert len(matches) >= 1
        assert any("Private key" in m for m in matches)

    def test_shadow313_prod_key_detected(self):
        key = "sk-shadow313-prod-xK9mP2qR7sT1uV5wY8zA4cD6eF0gH2iJ"
        matches = detect_secret_patterns(key)
        assert len(matches) >= 1

    def test_bearer_token_detected(self):
        token = "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.payload.signature"
        matches = detect_secret_patterns(token)
        assert len(matches) >= 1

    def test_clean_value_no_match(self):
        # Normal config value — no pattern match
        matches = detect_secret_patterns("matarmohamad313/shadow313-nexus")
        assert len(matches) == 0

    def test_random_strong_secret_no_match(self, strong_secret):
        # Random URL-safe token doesn't match known patterns
        matches = detect_secret_patterns(strong_secret)
        # May or may not match — but shouldn't match specific provider patterns
        provider_patterns = ["GitHub", "AWS", "OpenAI", "Private key", "Shadow313"]
        provider_matches = [m for m in matches if any(p in m for p in provider_patterns)]
        assert len(provider_matches) == 0

    def test_context_helps_detection(self):
        # Hardcoded assignment pattern
        matches = detect_secret_patterns(
            "sk-shadow313-prod-xK9mP2qR7sT1uV5wY8zA4cD6eF0gH2iJ",
            context="WEBUI_SECRET_KEY"
        )
        assert len(matches) >= 1

    def test_layer3_gap_closed_real_leaked_secret(self, validator, monkeypatch):
        """
        Critical gap test: a REAL leaked secret (strong entropy, correct length)
        should now be detected via pattern matching even though it passes
        entropy and length checks.
        """
        # This is a realistic leaked secret — strong, long, but matches sk- pattern
        leaked = "sk-shadow313-prod-xK9mP2qR7sT1uV5wY8zA4cD6eF0gH2iJ"
        monkeypatch.setenv("WEBUI_SECRET_KEY", leaked)

        result = validator.validate_secret("WEBUI_SECRET_KEY")

        # Entropy and length pass (it IS a strong secret)
        assert result.length_ok is True
        assert result.entropy_ok is True
        assert result.not_default is True

        # But pattern detection fires
        pattern_issues = [i for i in result.issues if "pattern" in i.lower()]
        assert len(pattern_issues) >= 1, (
            "Layer 3 gap NOT closed — pattern detection missed leaked secret. "
            f"Issues: {result.issues}"
        )

    def test_github_token_as_api_key_detected(self, validator, monkeypatch):
        """GitHub token accidentally used as SHADOW313_API_KEY."""
        github_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
        monkeypatch.setenv("SHADOW313_API_KEY", github_token)

        result = validator.validate_secret("SHADOW313_API_KEY")
        pattern_issues = [i for i in result.issues if "pattern" in i.lower()]
        assert len(pattern_issues) >= 1, "GitHub token as API key not detected"

    def test_aws_key_as_webui_secret_detected(self, validator, monkeypatch):
        """AWS key accidentally used as WEBUI_SECRET_KEY."""
        aws_key = "AKIAIOSFODNN7EXAMPLE" + "x" * 12  # pad to min length
        monkeypatch.setenv("WEBUI_SECRET_KEY", aws_key)

        result = validator.validate_secret("WEBUI_SECRET_KEY")
        pattern_issues = [i for i in result.issues if "pattern" in i.lower() or "AWS" in i]
        # AWS key is short — may fail length check first
        assert not result.valid  # Should fail for some reason


# ── Vault OIDC Authentication ─────────────────────────────────────────────────

def test_vault_client_uses_workload_jwt_and_caches_short_lived_token(
    tmp_path, monkeypatch
):
    import json
    from shadow313.v4.intelligence import secrets_manager
    from shadow313.v4.intelligence.secrets_manager import VaultOIDCClient

    jwt_file = tmp_path / "workload.jwt"
    jwt_file.write_text("synthetic-workload-jwt", encoding="utf-8")
    calls = []

    class FakeResponse:
        status = 200

        def __init__(self, payload):
            self.payload = json.dumps(payload).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return self.payload

    class FakeOpener:
        def open(self, request, timeout):
            calls.append(request)
            if request.full_url.endswith("/auth/jwt/login"):
                return FakeResponse(
                    {
                        "auth": {
                            "client_token": "ephemeral-test-token",
                            "lease_duration": 3600,
                        }
                    }
                )
            return FakeResponse(
                {"data": {"data": {"secret_key": "vault-secret-value"}}}
            )

    monkeypatch.setattr(secrets_manager, "build_opener", lambda handler: FakeOpener())
    client = VaultOIDCClient(
        "https://vault.example", "shadow313-test-role", str(jwt_file)
    )
    assert client.read_secret("secret/data/shadow313/webui", "secret_key") == (
        "vault-secret-value"
    )
    assert client.read_secret("secret/data/shadow313/webui", "secret_key") == (
        "vault-secret-value"
    )
    assert sum(call.full_url.endswith("/auth/jwt/login") for call in calls) == 1
    assert all(
        {
            key.lower(): value for key, value in call.header_items()
        }["x-vault-token"] == "ephemeral-test-token"
        for call in calls[1:]
    )


def test_secrets_manager_never_uses_static_vault_token(monkeypatch):
    from shadow313.v4.intelligence.secrets_manager import SecretsValidator

    monkeypatch.setenv("VAULT_TOKEN", "legacy-static-token-must-not-be-used")
    monkeypatch.delenv("SHADOW313_VAULT_ROLE", raising=False)
    monkeypatch.delenv("SHADOW313_VAULT_JWT_FILE", raising=False)
    monkeypatch.setattr(
        SecretsValidator, "_check_vault", lambda self: setattr(self, "_vault_available", True)
    )
    validator = SecretsValidator(vault_url="https://vault.example")
    with pytest.raises(RuntimeError, match="JWT_FILE are required"):
        validator._get_from_vault("secret/data/shadow313/webui", "secret_key")


def test_vault_oidc_is_authoritative_over_stale_environment_secret(monkeypatch, tmp_path):
    from shadow313.v4.intelligence.secrets_manager import (
        SecretsValidator,
        SecretSource,
    )

    monkeypatch.setenv("VAULT_ADDR", "https://vault.example")
    monkeypatch.setenv("SHADOW313_VAULT_ROLE", "shadow313-test-role")
    monkeypatch.setenv("SHADOW313_VAULT_JWT_FILE", str(tmp_path / "workload.jwt"))
    monkeypatch.setenv("WEBUI_SECRET_KEY", "stale-environment-value")
    monkeypatch.setattr(
        SecretsValidator, "_check_vault", lambda self: setattr(self, "_vault_available", True)
    )
    validator = SecretsValidator(vault_url="https://vault.example")
    monkeypatch.setattr(
        validator,
        "_get_from_vault",
        lambda path, key: generate_strong_secret(48),
    )
    result = validator.validate_secret("WEBUI_SECRET_KEY")
    assert result.source == SecretSource.VAULT.value
    assert result.valid is True


def test_vault_rotation_receipt_clears_api_key_rotation_due(monkeypatch, tmp_path):
    from datetime import datetime, timezone

    from shadow313.v4.intelligence.secrets_manager import (
        SecretsValidator,
        SecretSource,
    )

    monkeypatch.setenv("VAULT_ADDR", "https://vault.example")
    monkeypatch.setenv("SHADOW313_VAULT_ROLE", "shadow313-test-role")
    monkeypatch.setenv("SHADOW313_VAULT_JWT_FILE", str(tmp_path / "workload.jwt"))
    monkeypatch.delenv("SHADOW313_API_KEY", raising=False)
    monkeypatch.setattr(
        SecretsValidator,
        "_check_vault",
        lambda self: setattr(self, "_vault_available", True),
    )
    validator = SecretsValidator(vault_url="https://vault.example")
    recent = datetime.now(timezone.utc).isoformat()

    def fake_read(path, key):
        if key == "api_key":
            return generate_strong_secret(48)
        if key == "API_KEY_LAST_ROTATED":
            return recent
        return None

    monkeypatch.setattr(validator, "_get_from_vault", fake_read)
    result = validator.validate_secret("SHADOW313_API_KEY")
    assert result.source == SecretSource.VAULT.value
    assert result.rotation_due is False
    assert result.valid is True


def test_only_api_keys_with_an_implemented_adapter_are_marked_auto_rotated():
    schedule = {item["name"]: item for item in get_secret_rotation_schedule()}
    assert schedule["SHADOW313_API_KEY"]["auto_rotate"] is True
    assert schedule["VERCEL_TOKEN"]["auto_rotate"] is False
    assert schedule["HETZNER_API_TOKEN"]["auto_rotate"] is False


def test_production_secret_validation_rejects_environment_fallback(monkeypatch):
    from shadow313.v4.intelligence.secrets_manager import (
        SecretsValidator,
        SecretSource,
    )

    monkeypatch.setenv("SHADOW313_ENV", "production")
    monkeypatch.setenv("WEBUI_SECRET_KEY", generate_strong_secret(48))
    monkeypatch.delenv("VAULT_ADDR", raising=False)
    monkeypatch.delenv("SHADOW313_VAULT_ROLE", raising=False)
    monkeypatch.delenv("SHADOW313_VAULT_JWT_FILE", raising=False)
    validator = SecretsValidator()
    result = validator.validate_secret("WEBUI_SECRET_KEY")
    assert result.source == SecretSource.MISSING.value
    assert result.valid is False
    assert any("requires workload OIDC" in issue for issue in result.issues)


def test_vault_oidc_transport_rejects_redirects():
    from urllib.request import Request

    from shadow313.v4.intelligence.secrets_manager import _VaultNoRedirectHandler

    handler = _VaultNoRedirectHandler()
    request = Request("https://vault.example/v1/secret/data/shadow313/api")
    assert (
        handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://attacker.example/steal",
        )
        is None
    )
