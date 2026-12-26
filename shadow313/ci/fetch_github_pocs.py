"""Stage 3 — Trending GitHub PoC Repository Metadata Analyzer."""
from __future__ import annotations

from typing import Any

import urllib.parse

import requests
from shadow313.core.safe_http import validate_http_url

ALLOWED_HOSTS = frozenset({"services.nvd.nist.gov", "api.osv.dev", "api.github.com"})


def fetch_json_allowlisted(url: str, timeout: int = 15) -> dict[str, Any]:
    validate_http_url(url)
    host = urllib.parse.urlsplit(url).hostname or ""
    if host not in ALLOWED_HOSTS:
        raise ValueError(f"Disallowed supply-chain feed host: {host}")
    response = requests.get(
        url,
        headers={"Accept": "application/json", "User-Agent": "Shadow313-CI/4.0.1"},
        timeout=timeout,
        allow_redirects=False,
    )
    if 300 <= response.status_code < 400:
        raise ValueError("Supply-chain feed redirects are not allowed")
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError("Supply-chain feed returned an invalid JSON object")
    return data
