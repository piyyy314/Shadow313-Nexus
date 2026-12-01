"""IPFS CID validation and local-only endpoint tests."""

import pytest

from shadow313.quantum_platform.ipfs import LocalIPFSClient


def test_ipfs_client_rejects_non_local_endpoint():
    with pytest.raises(ValueError, match="local HTTP IPFS"):
        LocalIPFSClient("https://example.com:5001")


def test_ipfs_client_rejects_remote_http_endpoint():
    with pytest.raises(ValueError, match="local HTTP IPFS"):
        LocalIPFSClient("http://example.com:5001")
