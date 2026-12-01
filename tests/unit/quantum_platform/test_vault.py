"""Provider credential vault regression tests."""
import json

import pytest

from shadow313.quantum_platform.vault import (
    SecretUnavailableError,
    get_secret,
    set_secret,
)


def test_get_secret_raises_declared_error_when_not_configured(monkeypatch):
    monkeypatch.delenv("SHADOW313_TEST_PROVIDER_SECRET", raising=False)
    with pytest.raises(
        SecretUnavailableError, match="not configured|could not retrieve"
    ):
        get_secret("SHADOW313_TEST_PROVIDER_SECRET")


def test_get_secret_reads_environment_without_keyring(monkeypatch):
    monkeypatch.setenv("SHADOW313_TEST_PROVIDER_SECRET", "test-only-value")
    assert get_secret("SHADOW313_TEST_PROVIDER_SECRET") == "test-only-value"


def test_secret_names_and_values_are_validated():
    with pytest.raises(ValueError, match="environment-style"):
        get_secret("invalid-name")
    with pytest.raises(ValueError, match="environment-style"):
        set_secret("invalid-name", "value")
    with pytest.raises(ValueError, match="cannot be empty"):
        set_secret("VALID_NAME", "")


def test_get_secret_does_not_hide_permission_errors(monkeypatch):
    import sys
    from types import SimpleNamespace

    fake_keyring = SimpleNamespace(
        errors=SimpleNamespace(KeyringError=type("KeyringError", (Exception,), {})),
        get_password=lambda service, name: (_ for _ in ()).throw(
            PermissionError("denied")
        ),
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)
    monkeypatch.delenv("SHADOW313_TEST_PERMISSION_SECRET", raising=False)
    with pytest.raises(PermissionError, match="denied"):
        get_secret("SHADOW313_TEST_PERMISSION_SECRET")


def test_get_secret_translates_only_keyring_backend_errors(monkeypatch):
    import sys
    from types import SimpleNamespace

    keyring_error = type("KeyringError", (Exception,), {})
    fake_keyring = SimpleNamespace(
        errors=SimpleNamespace(KeyringError=keyring_error),
        get_password=lambda service, name: (_ for _ in ()).throw(
            keyring_error("backend down")
        ),
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)
    monkeypatch.delenv("SHADOW313_TEST_KEYRING_SECRET", raising=False)
    with pytest.raises(SecretUnavailableError, match="could not retrieve"):
        get_secret("SHADOW313_TEST_KEYRING_SECRET")


def test_vault_oidc_provider_uses_short_lived_jwt_and_caches_token():
    from shadow313.quantum_platform.vault import VaultOIDCSecretProvider

    class FakeProvider(VaultOIDCSecretProvider):
        def __init__(self):
            super().__init__(
                "https://vault.example",
                "shadow313-test-role",
                lambda: "workload-jwt",
            )
            self.calls = []

        def _request(self, path, *, method, payload=None, token=None):
            self.calls.append((path, method, token))
            if path == "auth/jwt/login":
                return {
                    "auth": {
                        "client_token": "short-lived-vault-token",
                        "lease_duration": 3600,
                    }
                }
            return {"data": {"data": {"API_KEY": "rotated-secret-value"}}}

    provider = FakeProvider()
    assert provider.read_secret("secret/data/shadow313/quantum", "API_KEY") == (
        "rotated-secret-value"
    )
    assert provider.read_secret("secret/data/shadow313/quantum", "API_KEY") == (
        "rotated-secret-value"
    )
    assert sum(call[0] == "auth/jwt/login" for call in provider.calls) == 1
    assert all(call[2] == "short-lived-vault-token" for call in provider.calls[1:])


def test_vault_oidc_provider_rejects_non_https_and_path_traversal():
    from shadow313.quantum_platform.vault import VaultOIDCSecretProvider

    with pytest.raises(ValueError, match="HTTPS"):
        VaultOIDCSecretProvider("http://vault.example", "role", lambda: "jwt")

    provider = VaultOIDCSecretProvider(
        "https://vault.example", "role", lambda: "jwt"
    )
    with pytest.raises(ValueError, match="valid identifiers"):
        provider.read_secret("secret/data/../admin", "API_KEY")


def test_partial_vault_oidc_configuration_fails_closed(monkeypatch):
    monkeypatch.delenv("SHADOW313_TEST_PARTIAL_VAULT_SECRET", raising=False)
    monkeypatch.setenv("SHADOW313_VAULT_ADDR", "https://vault.example")
    monkeypatch.delenv("SHADOW313_VAULT_ROLE", raising=False)
    monkeypatch.delenv("SHADOW313_VAULT_JWT_FILE", raising=False)
    with pytest.raises(SecretUnavailableError, match="configuration is incomplete"):
        get_secret("SHADOW313_TEST_PARTIAL_VAULT_SECRET")


def test_configured_vault_is_authoritative_over_environment_fallback(
    monkeypatch, tmp_path
):
    from shadow313.quantum_platform.vault import VaultOIDCSecretProvider

    jwt_file = tmp_path / "workload.jwt"
    jwt_file.write_text("short-lived-workload-jwt", encoding="utf-8")
    monkeypatch.setenv("SHADOW313_TEST_VAULT_SECRET", "stale-env-value")
    monkeypatch.setenv("SHADOW313_VAULT_ADDR", "https://vault.example")
    monkeypatch.setenv("SHADOW313_VAULT_ROLE", "shadow313-runtime")
    monkeypatch.setenv("SHADOW313_VAULT_JWT_FILE", str(jwt_file))
    monkeypatch.setattr(
        VaultOIDCSecretProvider,
        "read_secret",
        lambda self, path, key: "vault-current-value",
    )

    assert get_secret("SHADOW313_TEST_VAULT_SECRET") == "vault-current-value"


def test_vault_api_key_provider_loads_overlap_and_expiry_without_restart():

    from shadow313.quantum_platform.vault import create_vault_api_key_provider

    old_key = "o" * 40
    new_key = "n" * 40

    class FakeVault:
        def __init__(self):
            self.document = {
                "keys": [
                    {"value": old_key, "expires_at": None},
                    {"value": "x" * 40, "expires_at": 1},
                ]
            }

        def read_secret(self, path, field):
            assert path == "secret/data/shadow313/api"
            assert field == "API_KEYS_JSON"
            return json.dumps(self.document)

    vault = FakeVault()
    provider = create_vault_api_key_provider(
        vault, "secret/data/shadow313/api"
    )
    assert provider() == {old_key: None}
    vault.document = {
        "keys": [
            {"value": old_key, "expires_at": None},
            {"value": new_key, "expires_at": None},
        ]
    }
    assert provider() == {old_key: None, new_key: None}


def test_vault_api_key_rotation_keeps_bounded_overlap_and_prunes_expired_keys():

    from shadow313.quantum_platform.vault_rotation import rotate_api_key_document

    old_key = "o" * 40
    expired_key = "e" * 40
    new_key = "n" * 40
    updated, count = rotate_api_key_document(
        {
            "other_setting": "preserved",
            "API_KEYS_JSON": json.dumps(
                {
                    "keys": [
                        {"value": old_key, "expires_at": None},
                        {"value": expired_key, "expires_at": 99},
                    ]
                }
            ),
        },
        now=100,
        overlap_seconds=3600,
        new_key=new_key,
    )
    document = json.loads(updated["API_KEYS_JSON"])
    assert count == 2
    assert updated["other_setting"] == "preserved"
    assert updated["api_key"] == new_key
    assert updated["API_KEY_LAST_ROTATED"]
    assert document["keys"] == [
        {"value": old_key, "expires_at": 3700.0},
        {"value": new_key, "expires_at": None},
    ]


def test_vault_api_key_rotation_rejects_invalid_overlap_and_duplicate_new_key():
    from shadow313.quantum_platform.vault_rotation import rotate_api_key_document

    with pytest.raises(ValueError, match="at least 60"):
        rotate_api_key_document({}, overlap_seconds=30)
    with pytest.raises(ValueError, match="differ"):
        rotate_api_key_document(
            {
                "API_KEYS_JSON": (
                    '{"keys":[{"value":"' + "a" * 40 + '","expires_at":null}]}'
                )
            },
            new_key="a" * 40,
        )


def test_production_secret_resolution_requires_vault_oidc(monkeypatch):
    from shadow313.quantum_platform.vault import SecretUnavailableError

    monkeypatch.setenv("SHADOW313_ENV", "production")
    monkeypatch.setenv("SHADOW313_TEST_STATIC_SECRET", "static-test-secret")
    monkeypatch.delenv("SHADOW313_VAULT_ADDR", raising=False)
    monkeypatch.delenv("SHADOW313_VAULT_ROLE", raising=False)
    monkeypatch.delenv("SHADOW313_VAULT_JWT_FILE", raising=False)
    with pytest.raises(SecretUnavailableError, match="requires workload OIDC"):
        get_secret("SHADOW313_TEST_STATIC_SECRET")


def test_rotation_caps_existing_key_expiry_to_overlap_deadline():

    from shadow313.quantum_platform.vault_rotation import rotate_api_key_document

    now = 100
    updated, _ = rotate_api_key_document(
        {
            "API_KEYS_JSON": json.dumps(
                {
                    "keys": [
                        {"value": "s" * 40, "expires_at": 1_500},
                        {"value": "l" * 40, "expires_at": 7_200},
                    ]
                }
            )
        },
        now=now,
        overlap_seconds=3_600,
        new_key="n" * 40,
    )
    keys = json.loads(updated["API_KEYS_JSON"])["keys"]
    expiry = {entry["value"]: entry["expires_at"] for entry in keys}
    assert expiry["s" * 40] == 1_500
    assert expiry["l" * 40] == 3_700
