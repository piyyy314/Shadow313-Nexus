"""Regression tests for explicit certificate audit failure states."""

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from shadow313.modules.quantum.cert_auditor import CertificateAuditor


class FakeRSAKey:
    key_size = 2048


class FakeCertificate:
    subject = SimpleNamespace(rfc4514_string=lambda: "CN=example.test")
    issuer = SimpleNamespace(rfc4514_string=lambda: "CN=example.test")
    not_valid_before_utc = datetime(2026, 1, 1, tzinfo=timezone.utc)
    not_valid_after_utc = datetime(2027, 1, 1, tzinfo=timezone.utc)

    def public_key(self):
        return FakeRSAKey()

    @property
    def signature_hash_algorithm(self):
        raise RuntimeError("signature metadata unavailable")


class CompleteFakeCertificate(FakeCertificate):
    @property
    def signature_hash_algorithm(self):
        return SimpleNamespace(name="sha256")


def test_signature_hash_failure_is_reported_as_partial():
    result = CertificateAuditor()._analyse_crypto_cert(FakeCertificate())

    assert result["status"] == "partial"
    assert result["analysis_errors"] == [
        {
            "check": "signature_hash",
            "status": "error",
            "error_type": "RuntimeError",
        }
    ]


def test_complete_certificate_analysis_has_explicit_status():
    result = CertificateAuditor()._analyse_crypto_cert(CompleteFakeCertificate())

    assert result["status"] == "complete"
    assert result["analysis_errors"] == []


def test_file_read_failure_is_an_error_not_a_clean_audit(tmp_path):
    missing = tmp_path / "missing.pem"

    result = CertificateAuditor().audit_file(str(missing))

    assert result["status"] == "error"
    assert result["error_type"] == "FileNotFoundError"
    assert result["path"] == str(missing)
    assert result["findings"] == []
    assert "error" not in result


def test_openssl_timeout_is_an_explicit_error(monkeypatch):
    def timeout(*_args, **_kwargs):
        raise __import__("subprocess").TimeoutExpired("openssl", 10)

    monkeypatch.setattr("shadow313.modules.quantum.cert_auditor.subprocess.check_output", timeout)
    result = CertificateAuditor()._openssl_audit("certificate.pem")

    assert result["status"] == "error"
    assert result["error_type"] == "TimeoutExpired"
    assert result["findings"] == []
    assert "raw_output" not in result
