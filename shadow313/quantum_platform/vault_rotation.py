"""Safe rotation primitives for Shadow313-owned API credentials in Vault."""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any


def rotate_api_key_document(
    secret_data: dict[str, Any],
    *,
    field: str = "API_KEYS_JSON",
    now: float | None = None,
    overlap_seconds: int = 86_400,
    new_key: str | None = None,
    current_key_field: str = "api_key",
) -> tuple[dict[str, Any], int]:
    """Return updated KV2 data with old/new API keys overlapping temporarily.

    Existing active keys remain valid through the overlap window. Expired keys
    are removed, and one fresh key is appended. The key value is never logged.
    """
    if overlap_seconds < 60:
        raise ValueError("API key overlap must be at least 60 seconds.")
    timestamp = time.time() if now is None else now
    generated_key = new_key or secrets.token_urlsafe(48)
    if not isinstance(generated_key, str) or len(generated_key) < 32:
        raise ValueError("Generated API key must contain at least 32 characters.")

    document: dict[str, Any] = {"keys": []}
    raw = secret_data.get(field)
    if raw:
        try:
            document = json.loads(raw)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("Vault API key document is not valid JSON.") from exc
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise ValueError("Vault API key document must contain a keys array.")

    overlap_end = timestamp + overlap_seconds
    retained: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in document["keys"]:
        if not isinstance(entry, dict):
            raise ValueError("Vault API key entries must be objects.")
        value = entry.get("value")
        expires_at = entry.get("expires_at")
        if not isinstance(value, str) or len(value) < 32:
            raise ValueError("Existing API keys must contain at least 32 characters.")
        if expires_at is not None and (
            isinstance(expires_at, bool) or not isinstance(expires_at, (int, float))
        ):
            raise ValueError("API key expiry must be a Unix timestamp or null.")
        if expires_at is not None and expires_at <= timestamp:
            continue
        if value in seen:
            continue
        seen.add(value)
        retained.append(
            {
                "value": value,
                "expires_at": (
                    max(float(expires_at), overlap_end) if expires_at is not None else overlap_end
                ),
            }
        )

    if generated_key in seen:
        raise ValueError("New API key must differ from all currently active keys.")
    retained.append({"value": generated_key, "expires_at": None})
    updated = dict(secret_data)
    updated[field] = json.dumps(
        {"keys": retained},
        sort_keys=True,
        separators=(",", ":"),
    )
    updated[current_key_field] = generated_key
    updated["API_KEY_LAST_ROTATED"] = datetime.fromtimestamp(
        timestamp, timezone.utc
    ).isoformat()
    return updated, len(retained)
