"""Provider credential vault regression tests."""

import pytest

from shadow313.quantum_platform.vault import (
    SecretUnavailableError,
    get_secret,
    set_secret,
)


def test_get_secret_raises_declared_error_when_not_configured(monkeypatch):
    monkeypatch.delenv("SHADOW313_TEST_PROVIDER_SECRET", raising=False)
    with pytest.raises(SecretUnavailableError, match="not configured"):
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
