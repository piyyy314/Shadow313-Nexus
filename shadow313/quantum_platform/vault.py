"""Local-first and OIDC-federated provider credential access."""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SecretUnavailableError(RuntimeError):
    """Raised when a requested provider credential is not configured."""


class VaultAuthenticationError(SecretUnavailableError):
    """Raised when workload JWT authentication to Vault fails."""


class VaultSecretReadError(SecretUnavailableError):
    """Raised when Vault cannot return the requested secret."""


class VaultOIDCSecretProvider:
    """Read Vault KV secrets using a workload JWT and short-lived Vault token.

    The JWT comes from the workload identity provider (for example a projected
    Kubernetes service-account JWT or a GitHub Actions OIDC token supplier).
    No static Vault token is persisted by this class.
    """

    def __init__(
        self,
        vault_addr: str,
        role: str,
        jwt_provider: Callable[[], str],
        *,
        timeout: float = 5.0,
    ) -> None:
        if timeout <= 0:
            raise ValueError("Vault timeout must be positive.")
        if not vault_addr.startswith("https://"):
            raise ValueError("Vault must be configured with an HTTPS endpoint.")
        if not role.strip():
            raise ValueError("Vault JWT role must be configured.")
        self.vault_addr = vault_addr.rstrip("/")
        self.role = role
        self.jwt_provider = jwt_provider
        self.timeout = timeout
        self._token: str | None = None
        self._token_expires_at = 0.0

    def _request(
        self,
        path: str,
        *,
        method: str,
        payload: dict | None = None,
        token: str | None = None,
    ) -> dict:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-Vault-Token"] = token
        request = Request(  # noqa: S310 - configured HTTPS Vault origin only
            f"{self.vault_addr}/v1/{path.lstrip('/')}",
            data=body,
            headers=headers,
            method=method,
        )
        try:
            # The URL is HTTPS-only and built from the configured Vault origin.
            with build_opener(_NoRedirectHandler()).open(
                request, timeout=self.timeout
            ) as response:  # noqa: S310
                result = json.loads(response.read().decode("utf-8"))
        except (
            HTTPError,
            URLError,
            TimeoutError,
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
        ) as exc:
            raise VaultSecretReadError(f"Vault request failed ({type(exc).__name__}).") from exc
        if not isinstance(result, dict):
            raise VaultSecretReadError("Vault returned a malformed response.")
        return result

    def _vault_token(self) -> str:
        if self._token and time.monotonic() < self._token_expires_at:
            return self._token
        jwt = self.jwt_provider()
        if not isinstance(jwt, str) or not jwt.strip():
            raise VaultAuthenticationError("Workload identity did not provide a JWT.")
        try:
            result = self._request(
                "auth/jwt/login",
                method="POST",
                payload={"role": self.role, "jwt": jwt},
            )
            auth = result["auth"]
            token = auth["client_token"]
            lease_duration = int(auth.get("lease_duration", 0))
            if not isinstance(token, str) or not token:
                raise ValueError("empty Vault token")
        except (KeyError, TypeError, ValueError, VaultSecretReadError) as exc:
            raise VaultAuthenticationError("Vault rejected workload JWT authentication.") from exc
        self._token = token
        self._token_expires_at = time.monotonic() + max(0, lease_duration - 15)
        return token

    def read_secret(self, path: str, key: str) -> str:
        """Read one key from a Vault KV v1 or KV v2 secret path."""
        if (
            not path
            or not re.fullmatch(r"[A-Za-z0-9._/-]+", path)
            or ".." in path.split("/")
            or not key
        ):
            raise ValueError("Vault secret path and key must be valid identifiers.")
        try:
            result = self._request(
                path,
                method="GET",
                token=self._vault_token(),
            )
            data = result["data"]
            if isinstance(data.get("data"), dict):
                data = data["data"]
            value = data[key]
            if not isinstance(value, str) or not value:
                raise ValueError("empty or non-string secret")
            return value
        except (KeyError, TypeError, ValueError, VaultSecretReadError) as exc:
            raise VaultSecretReadError(
                f"Vault secret {path!r}/{key!r} is unavailable or malformed."
            ) from exc


def _validate_name(name: str) -> None:
    if not name or not name.replace("_", "").isalnum():
        raise ValueError("Secret names must be non-empty environment-style identifiers.")


def get_secret(name: str) -> str:
    """Resolve a secret from env, OIDC-authenticated Vault, or the OS keychain.

    In production, configure SHADOW313_VAULT_ADDR, SHADOW313_VAULT_ROLE and
    SHADOW313_VAULT_JWT_FILE. The file must be supplied by a workload identity
    mechanism and contain a short-lived JWT; do not put a static Vault token
    in this file.
    """
    _validate_name(name)
    vault_addr = os.environ.get("SHADOW313_VAULT_ADDR")
    vault_role = os.environ.get("SHADOW313_VAULT_ROLE")
    jwt_file = os.environ.get("SHADOW313_VAULT_JWT_FILE")
    if os.environ.get("SHADOW313_ENV", "").lower() == "production" and not all(
        (vault_addr, vault_role, jwt_file)
    ):
        raise SecretUnavailableError(
            "Production secret access requires workload OIDC authentication to Vault."
        )
    if any((vault_addr, vault_role, jwt_file)):
        if vault_addr is None or vault_role is None or jwt_file is None:
            raise SecretUnavailableError(
                "Vault OIDC configuration is incomplete; refusing local fallback."
            )
        path = os.environ.get("SHADOW313_VAULT_KV_PATH", "secret/data/shadow313/quantum")
        provider = VaultOIDCSecretProvider(
            vault_addr,
            vault_role,
            lambda: Path(jwt_file).read_text(encoding="utf-8").strip(),
        )
        return provider.read_secret(path, name)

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
        raise SecretUnavailableError(f"OS keychain could not retrieve secret {name!r}.") from exc

    if not value:
        raise SecretUnavailableError(f"Required secret {name!r} is not configured.")
    return value


def set_secret(name: str, value: str) -> None:
    """Store a developer-workstation secret in the OS keychain."""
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
        raise SecretUnavailableError("OS keychain could not persist the secret.") from exc


def create_vault_api_key_provider(
    provider: VaultOIDCSecretProvider,
    path: str,
    *,
    field: str = "API_KEYS_JSON",
) -> Callable[[], dict[str, float | None]]:
    """Build a live API-key loader for create_app(api_key_provider=...).

    Vault stores a JSON object shaped as {"keys": [{"value": "...",
    "expires_at": null}, ...]}. Each request reloads the active set so a
    scheduled rotation can overlap old/new keys and later revoke the old key
    without restarting the API process.
    """

    def load_active_keys() -> dict[str, float | None]:
        raw = provider.read_secret(path, field)
        try:
            payload = json.loads(raw)
            entries = payload["keys"]
            if not isinstance(entries, list):
                raise TypeError("keys must be a list")
            active: dict[str, float | None] = {}
            for entry in entries:
                value = entry["value"]
                expires_at = entry.get("expires_at")
                if not isinstance(value, str) or len(value) < 32:
                    raise ValueError("API keys must contain at least 32 characters")
                if expires_at is not None and (
                    isinstance(expires_at, bool) or not isinstance(expires_at, (int, float))
                ):
                    raise ValueError("API key expiry must be a Unix timestamp or null")
                if expires_at is None or expires_at > time.time():
                    active[value] = float(expires_at) if expires_at is not None else None
            if not active:
                raise ValueError("Vault contains no active API keys")
            return active
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise VaultSecretReadError(
                "Vault API-key rotation document is invalid or has no active keys."
            ) from exc

    return load_active_keys
