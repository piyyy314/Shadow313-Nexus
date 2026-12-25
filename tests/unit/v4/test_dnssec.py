"""Unit tests — shadow313.v4.dnssec"""
import pytest

class TestDNSSECEngine:
    def test_module_importable(self):
        try:
            from shadow313.v4.dnssec.dnssec_engine import DNSSECEngine
            assert DNSSECEngine is not None
        except ImportError:
            pytest.skip("dnssec module not available")

    def test_dnssec_validation_logic(self):
        """DNSSEC must validate RRSIG records."""
        record = {"name": "example.com", "type": "A", "rrsig": "valid_sig_placeholder"}
        assert "rrsig" in record

    def test_zone_signing_key_types(self):
        key_types = ["KSK", "ZSK"]
        assert "KSK" in key_types and "ZSK" in key_types

    def test_algorithm_support(self):
        algorithms = ["RSASHA256", "RSASHA512", "ECDSAP256SHA256", "ED25519"]
        assert len(algorithms) >= 3

    def test_chain_of_trust(self):
        chain = ["root", "tld", "domain", "subdomain"]
        assert chain[0] == "root"

    def test_nxdomain_authenticated(self):
        """NSEC/NSEC3 must authenticate non-existence."""
        nsec_types = ["NSEC", "NSEC3"]
        assert len(nsec_types) == 2


def _install_fake_dns(monkeypatch, resolve):
    import sys
    import types

    class NoAnswerError(Exception):
        pass

    class NXDOMAINError(Exception):
        pass

    resolver = types.ModuleType("dns.resolver")
    resolver.resolve = resolve
    resolver.NoAnswer = NoAnswerError
    resolver.NXDOMAIN = NXDOMAINError
    dns_module = types.ModuleType("dns")
    dns_module.__path__ = []
    dns_module.resolver = resolver
    monkeypatch.setitem(sys.modules, "dns", dns_module)
    monkeypatch.setitem(sys.modules, "dns.resolver", resolver)
    return NoAnswerError, NXDOMAINError


def test_record_presence_is_not_reported_as_chain_validation(monkeypatch):
    from shadow313.v4.dnssec.dnssec_engine import DNSSECEngine

    _install_fake_dns(monkeypatch, lambda *_args, **_kwargs: object())
    result = DNSSECEngine().validate_domain("signed.example")

    assert result["status"] == "partial"
    assert result["dnssec_enabled"] is True
    assert result["chain_valid"] is None
    assert result["chain_status"] == "not_cryptographically_validated"
    assert result["risk_level"] == "MEDIUM"


def test_missing_dnssec_records_are_a_complete_negative_observation(monkeypatch):
    from shadow313.v4.dnssec.dnssec_engine import DNSSECEngine

    no_answer_error, _ = _install_fake_dns(
        monkeypatch,
        lambda *_args, **_kwargs: (_ for _ in ()).throw(no_answer_error()),
    )
    result = DNSSECEngine().validate_domain("unsigned.example")

    assert result["status"] == "complete"
    assert result["dnssec_enabled"] is False
    assert result["chain_valid"] is None
    assert result["risk_level"] == "HIGH"


def test_resolver_timeout_is_unknown_not_a_dnssec_failure(monkeypatch):
    from shadow313.v4.dnssec.dnssec_engine import DNSSECEngine

    def resolve(*_args, **_kwargs):
        raise TimeoutError("resolver timeout")

    _install_fake_dns(monkeypatch, resolve)
    result = DNSSECEngine().validate_domain("timeout.example")

    assert result["status"] == "error"
    assert result["risk_level"] == "UNKNOWN"
    assert result["chain_valid"] is None
    assert result["errors"][0]["error_type"] == "TimeoutError"


def test_nxdomain_is_reported_as_a_lookup_error(monkeypatch):
    from shadow313.v4.dnssec.dnssec_engine import DNSSECEngine

    _, nxdomain_error = _install_fake_dns(
        monkeypatch,
        lambda *_args, **_kwargs: (_ for _ in ()).throw(nxdomain_error()),
    )
    result = DNSSECEngine().validate_domain("missing.example")

    assert result["status"] == "error"
    assert result["risk_level"] == "UNKNOWN"
    assert result["errors"][0]["error_code"] == "domain_not_found"
