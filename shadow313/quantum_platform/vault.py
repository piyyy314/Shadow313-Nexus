"""Local-first provider credential access."""

from __future__ import annotations

import os


class SecretUnavailableError(RuntimeError):
    """Raised when a requested provider credential is not configured."""


def _validate_name(name: str) -> None:
    if not name or not name.replace("_", "").isalnum():
        raise ValueError(
            "Secret names must be non-empty environment-style identifiers."
        )


def get_secret(name: str) -> str:
    """Read a secret from the environment or OS keychain; never log its value.

    Only an absent optional keyring package or a keyring backend error is
    translated to SecretUnavailableError. Permission and programming errors
    are deliberately allowed to retain their original type and traceback.
    """
    _validate_name(name)
    value = os.environ.get(name)
    if value:
        return value

    try:
        import keyring
    except ImportError as exc:
        raise SecretUnavailableError(
            f"Required secret {name!r} is not configured and keyring is unavailable."
        ) from exc

    try:
        value = keyring.get_password("shadow313-quantum", name)
    except keyring.errors.KeyringError as exc:
        raise SecretUnavailableError(
            f"OS keychain could not retrieve secret {name!r}."
        ) from exc

    if not value:
        raise SecretUnavailableError(f"Required secret {name!r} is not configured.")
    return value


def set_secret(name: str, value: str) -> None:
    """Store a provider secret in the OS keychain."""
    _validate_name(name)
    if not value:
        raise ValueError("Secret value cannot be empty.")

    try:
        import keyring
    except ImportError as exc:
        raise SecretUnavailableError(
            "OS keychain support is unavailable; secret was not persisted."
        ) from exc

    try:
        keyring.set_password("shadow313-quantum", name, value)
    except keyring.errors.KeyringError as exc:
        raise SecretUnavailableError(
            "OS keychain could not persist the secret."
        ) from exc
