"""Local-first provider credential access."""

from __future__ import annotations

import os


class SecretUnavailableError(RuntimeError):
    """Raised when a requested provider credential is not configured."""


def get_secret(name: str) -> str:
    """Read a secret from the environment or OS keychain; never log its value."""
    if not name or not name.replace("_", "").isalnum():
        raise ValueError("Secret names must be non-empty environment-style identifiers.")
    value = os.environ.get(name)
    if value:
        return value
    try:
        import keyring
        value = keyring.get_password("shadow313-quantum", name)
    except Exception:
        value = None
    if not value:
        raise SecretUnavailableError(f"Required secret {name!r} is not configured.")
    return value


def set_secret(name: str, value: str) -> None:
    """Store a provider secret in the OS keychain."""
    if not name or not name.replace("_", "").isalnum():
        raise ValueError("Secret names must be non-empty environment-style identifiers.")
    if not value:
        raise ValueError("Secret value cannot be empty.")
    try:
        import keyring
        keyring.set_password("shadow313-quantum", name, value)
    except Exception as exc:
        raise SecretUnavailableError(
            "OS keychain is unavailable; secret was not persisted."
        ) from exc
