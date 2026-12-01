"""Optional local IPFS anchoring; never invents a CID on failure."""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit
from urllib.request import Request

from shadow313.core.safe_http import safe_urlopen


_CID_PATTERN = re.compile(r"(?:Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{20,})")


class IPFSUnavailable(RuntimeError):
    """Raised when a configured local IPFS node cannot anchor or retrieve data."""


class LocalIPFSClient:
    def __init__(self, api_url: str = "http://127.0.0.1:5001", timeout: float = 10.0):
        parsed = urlsplit(api_url)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("Only a local HTTP IPFS API endpoint is permitted by default.")
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout

    def add_json(self, value: dict) -> str:
        request = Request(
            f"{self.api_url}/api/v0/add?pin=true",
            data=json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with safe_urlopen(request, timeout=self.timeout, allow_private=True) as response:
                payload = json.loads(response.read())
        except Exception as exc:
            raise IPFSUnavailable("Local IPFS node did not confirm the add operation.") from exc
        cid = payload.get("Hash")
        if not isinstance(cid, str) or not _CID_PATTERN.fullmatch(cid):
            raise IPFSUnavailable("Local IPFS node returned an invalid content identifier.")
        return cid

    def cat_json(self, cid: str) -> dict:
        if not _CID_PATTERN.fullmatch(cid):
            raise ValueError("Invalid IPFS CID.")
        request = Request(f"{self.api_url}/api/v0/cat?arg={cid}", method="POST")
        try:
            with safe_urlopen(request, timeout=self.timeout, allow_private=True) as response:
                value = json.loads(response.read())
        except Exception as exc:
            raise IPFSUnavailable("Local IPFS node could not retrieve the requested record.") from exc
        if not isinstance(value, dict):
            raise IPFSUnavailable("IPFS record is not a JSON object.")
        return value
