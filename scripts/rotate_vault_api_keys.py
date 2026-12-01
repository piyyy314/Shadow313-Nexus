#!/usr/bin/env python3
"""Rotate Shadow313-owned API keys in Vault KV v2 without exposing values."""

from __future__ import annotations

import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from shadow313.quantum_platform.vault_rotation import rotate_api_key_document


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _vault_request(base: str, path: str, token: str, *, method: str, payload=None):
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = Request(  # noqa: S310 - validated HTTPS Vault endpoint
        f"{base}/v1/{path}",
        data=body,
        headers={
            "X-Vault-Token": token,
            "Content-Type": "application/json",
        },
        method=method,
    )
    try:
        # Vault endpoint is HTTPS-only and path is constrained below.
        with build_opener(_NoRedirectHandler()).open(
            request, timeout=15
        ) as response:  # noqa: S310
            raw = response.read()
            return json.loads(raw.decode("utf-8")) if raw else {}
    except HTTPError:
        raise
    except (
        URLError,
        TimeoutError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        raise RuntimeError(
            f"Vault API-key rotation request failed ({type(exc).__name__})."
        ) from exc


def main() -> None:
    base = os.environ["VAULT_ADDR"].rstrip("/")
    token = os.environ["VAULT_TOKEN"]
    path = os.environ["VAULT_API_KEYS_PATH"].strip("/")
    field = os.environ.get("VAULT_API_KEYS_FIELD", "API_KEYS_JSON")
    overlap = int(os.environ.get("VAULT_API_KEY_OVERLAP_SECONDS", "86400"))

    parsed = urlsplit(base)
    if parsed.scheme != "https" or not parsed.hostname:
        raise SystemExit("Refusing non-HTTPS Vault endpoint.")
    if (
        not token
        or not path.startswith("secret/data/shadow313/")
        or not re.fullmatch(r"[A-Za-z0-9._/-]+", path)
        or ".." in path.split("/")
        or not field.replace("_", "").isalnum()
    ):
        raise SystemExit(
            "Vault token, API-key path, or field configuration is invalid."
        )

    try:
        current = _vault_request(base, path, token, method="GET")
        current_data = current["data"]["data"]
        if not isinstance(current_data, dict):
            raise ValueError("Vault KV2 response data is malformed.")
    except HTTPError as exc:
        if exc.code != 404:
            raise SystemExit(f"Vault KV2 read failed with HTTP {exc.code}.") from exc
        current_data = {}

    updated, active_count = rotate_api_key_document(
        current_data,
        field=field,
        overlap_seconds=overlap,
    )
    _vault_request(
        base,
        path,
        token,
        method="POST",
        payload={"data": updated},
    )
    print(
        "Vault API-key rotation completed: "
        f"{active_count} active/overlap key records stored at {path}."
    )


if __name__ == "__main__":
    main()
