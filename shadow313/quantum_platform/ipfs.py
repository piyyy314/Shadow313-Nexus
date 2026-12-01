"""Optional local IPFS anchoring; never invents a CID on failure."""

from __future__ import annotations

import json
import re
import uuid
from urllib import parse, request

# This module only opens an explicitly loopback-bound endpoint with redirects
# disabled. Ruff's generic S310 heuristic cannot infer those constructor guards.
# ruff: noqa: S310

_CID_PATTERN = re.compile(r"(?:Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{35,})")


class IPFSUnavailableError(RuntimeError):
    """Raised when a configured local IPFS node cannot anchor or retrieve data."""


class _NoRedirectHandler(request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


class LocalIPFSClient:
    def __init__(
        self, api_url: str = "http://127.0.0.1:5001", timeout: float = 10.0
    ):
        parsed = parse.urlsplit(api_url)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}
        ):
            raise ValueError("Only a local HTTP IPFS API endpoint is permitted by default.")
        if timeout <= 0:
            raise ValueError("IPFS timeout must be positive.")
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        self._opener = request.build_opener(_NoRedirectHandler())

    def _open_local(self, request_obj: request.Request):
        """Open only the loopback endpoint configured by this client."""
        return self._opener.open(request_obj, timeout=self.timeout)

    def add_json(self, value: dict) -> str:
        boundary = f"shadow313-{uuid.uuid4().hex}"
        serialized = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; filename="binding.json"\r\n'
            "Content-Type: application/json\r\n\r\n"
        ).encode("ascii") + serialized + f"\r\n--{boundary}--\r\n".encode("ascii")
        request_obj = request.Request(
            f"{self.api_url}/api/v0/add?pin=true",
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        try:
            with self._open_local(request_obj) as response:
                lines = [
                    line
                    for line in response.read().decode("utf-8").splitlines()
                    if line
                ]
            payload = json.loads(lines[-1]) if lines else {}
        except Exception as exc:
            raise IPFSUnavailableError(
                "Local IPFS node did not confirm the add operation."
            ) from exc
        cid = payload.get("Hash")
        if not isinstance(cid, str) or not _CID_PATTERN.fullmatch(cid):
            raise IPFSUnavailableError(
                "Local IPFS node returned an invalid content identifier."
            )
        return cid

    def cat_json(self, cid: str) -> dict:
        if not isinstance(cid, str) or not _CID_PATTERN.fullmatch(cid):
            raise ValueError("Invalid IPFS CID.")
        request_obj = request.Request(
            f"{self.api_url}/api/v0/cat?arg={parse.quote(cid, safe='')}",
            method="POST",
        )
        try:
            with self._open_local(request_obj) as response:
                value = json.loads(response.read())
        except Exception as exc:
            raise IPFSUnavailableError(
                "Local IPFS node could not retrieve the requested record."
            ) from exc
        if not isinstance(value, dict):
            raise IPFSUnavailableError("IPFS record is not a JSON object.")
        return value
