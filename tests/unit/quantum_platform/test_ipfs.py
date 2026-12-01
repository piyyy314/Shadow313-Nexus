"""IPFS CID validation and local-only endpoint tests."""

import pytest

from shadow313.quantum_platform.ipfs import _CID_PATTERN, LocalIPFSClient


def test_ipfs_client_rejects_non_local_endpoint():
    with pytest.raises(ValueError, match="local HTTP IPFS"):
        LocalIPFSClient("https://example.com:5001")


def test_ipfs_client_rejects_remote_http_endpoint():
    with pytest.raises(ValueError, match="local HTTP IPFS"):
        LocalIPFSClient("http://example.com:5001")


def test_cid_validation_rejects_short_base32_values():
    assert _CID_PATTERN.fullmatch("b" + "a" * 20) is None


def test_cidv1_base32_validation_requires_minimum_encoded_length():
    assert _CID_PATTERN.fullmatch("b" + "a" * 35)
