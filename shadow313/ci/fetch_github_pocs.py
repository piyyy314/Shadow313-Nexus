"""Stage 3 — Trending GitHub PoC Repository Metadata Analyzer."""
from __future__ import annotations

import json
import urllib.request
from typing import Any

from shadow313.core.safe_http import validate_http_url

ALLOWED_HOSTS = frozenset({"services.nvd.nist.gov", "api.osv.dev", "api.github.com"})


def fetch_json_allowlisted(url: str, timeout: int = 15) -> dict[str, Any]:
    validate_http_url(url)
    host = urllib.request.urlparse(url).hostname or ""
    if host not in ALLOWED_HOSTS:
        raise ValueError(f"Disallowed supply-chain feed host: {host}")
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "Shadow313-CI/4.0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - allowlisted HTTPS hosts only
        return json.loads(resp.read().decode("utf-8"))
