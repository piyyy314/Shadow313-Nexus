from __future__ import annotations

import socket
from urllib.request import Request

import pytest

from shadow313.core.safe_http import validate_http_url


def test_rejects_non_http_schemes():
    with pytest.raises(ValueError, match="Only HTTP and HTTPS"):
        validate_http_url("file:///etc/passwd")


def test_rejects_credentials_in_url():
    with pytest.raises(ValueError, match="Credentials"):
        validate_http_url("https://user:secret@example.com/api")


def test_blocks_loopback_and_private_ip_literals():
    with pytest.raises(ValueError, match="Private"):
        validate_http_url("http://127.0.0.1:8080/health")


def test_blocks_private_dns_resolution_by_default(monkeypatch):
    def fake_getaddrinfo(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="Private"):
        validate_http_url("https://internal.example/api")


def test_allows_private_target_only_when_explicitly_authorized():
    validate_http_url("http://127.0.0.1:11434/api/tags", allow_private=True)


def test_request_objects_are_validated():
    request = Request("https://example.com/api")
    with pytest.raises(ValueError, match="Private"):
        validate_http_url(request.full_url.replace("https://example.com", "http://192.168.1.5"))
