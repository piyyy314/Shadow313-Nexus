"""HTTP URL validation and redirect policy for outbound integrations."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit
from urllib.request import (
    BaseHandler,
    BaseHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    Request,
    build_opener,
)


def validate_http_url(url: str, *, allow_private: bool = False) -> None:
    """Require HTTP(S), reject credentials, and block non-public DNS targets by default."""
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are permitted")
    if not parsed.hostname:
        raise ValueError("URL must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials embedded in URLs are not permitted")

    if allow_private:
        return

    host = parsed.hostname
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            answers = socket.getaddrinfo(
                host,
                parsed.port or (443 if parsed.scheme.lower() == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except OSError as exc:
            raise ValueError("URL hostname could not be resolved") from exc
        addresses = {ipaddress.ip_address(answer[4][0]) for answer in answers}

    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Private, loopback, link-local, or reserved destinations are blocked")


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _ValidatedRedirectHandler(HTTPRedirectHandler):
    def __init__(self, allow_private: bool) -> None:
        super().__init__()
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_http_url(newurl, allow_private=self.allow_private)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_urlopen(
    request: str | Request,
    timeout: float = 10,
    *,
    allow_private: bool = False,
    context=None,
    allow_redirects: bool = True,
):
    """Open a validated HTTP(S) request; redirects are validated before following."""
    target = request.full_url if isinstance(request, Request) else str(request)
    validate_http_url(target, allow_private=allow_private)
    handlers: list[BaseHandler] = [
        _ValidatedRedirectHandler(allow_private) if allow_redirects else _NoRedirectHandler()
    ]
    if context is not None:
        handlers.append(HTTPSHandler(context=context))
    opener = build_opener(*handlers)
    # The URL has been scheme/host validated above and redirects are revalidated.
    return opener.open(request, timeout=timeout)
