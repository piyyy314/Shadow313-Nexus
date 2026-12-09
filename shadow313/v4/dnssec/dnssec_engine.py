"""DNSSEC record inspection and DNS tunneling heuristics.

This module inspects DNSSEC record presence. It does not perform cryptographic
chain-of-trust validation, and therefore never labels record presence as a
validated DNSSEC chain.
"""
from __future__ import annotations

import hashlib
import math
from datetime import datetime, timezone
from typing import Dict, List


class DNSSECEngine:
    RECORD_TYPES = {
        1: "A",
        2: "NS",
        5: "CNAME",
        15: "MX",
        28: "AAAA",
        43: "DS",
        46: "RRSIG",
        48: "DNSKEY",
    }

    def __init__(self):
        self._cache: Dict[str, Dict] = {}

    def validate_domain(self, domain: str) -> Dict:
        """Inspect DNSSEC record presence with explicit unknown/error outcomes."""
        result = {
            "domain": domain,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "unknown",
            "dnssec_enabled": False,
            "has_dnskey": False,
            "has_rrsig": False,
            "has_ds": False,
            "chain_valid": None,
            "chain_status": "unknown",
            "risk_level": "UNKNOWN",
            "findings": [],
            "errors": [],
            "mitre_ttps": [],
        }

        try:
            import dns.resolver
        except ImportError:
            result["status"] = "unavailable"
            result["findings"].append(
                "dnspython is not installed; DNSSEC record inspection was not performed"
            )
            self._cache[domain] = result
            return result
        except Exception as exc:
            result["status"] = "error"
            result["errors"].append(
                {"stage": "resolver_import", "error_type": type(exc).__name__}
            )
            self._cache[domain] = result
            return result

        queries = (
            (48, "has_dnskey"),
            (46, "has_rrsig"),
            (43, "has_ds"),
        )
        for record_type, result_key in queries:
            try:
                dns.resolver.resolve(
                    domain,
                    self.RECORD_TYPES[record_type],
                    lifetime=5,
                )
                result[result_key] = True
            except dns.resolver.NoAnswer:
                result[result_key] = False
            except dns.resolver.NXDOMAIN:
                result["status"] = "error"
                result["chain_status"] = "unknown"
                result["risk_level"] = "UNKNOWN"
                result["errors"].append(
                    {
                        "record_type": self.RECORD_TYPES[record_type],
                        "error_type": "NXDOMAIN",
                        "error_code": "domain_not_found",
                    }
                )
                self._cache[domain] = result
                return result
            except Exception as exc:
                result["errors"].append(
                    {
                        "record_type": self.RECORD_TYPES[record_type],
                        "error_type": type(exc).__name__,
                    }
                )

        if result["errors"]:
            result["status"] = "error"
            result["chain_status"] = "unknown"
            result["risk_level"] = "UNKNOWN"
            result["findings"].append(
                (
                    "One or more DNSSEC record queries failed; "
                    "no security verdict is available"
                )
            )
            self._cache[domain] = result
            return result

        result["dnssec_enabled"] = all(
            result[key] for key in ("has_dnskey", "has_rrsig", "has_ds")
        )
        result["chain_valid"] = None
        result["chain_status"] = "not_cryptographically_validated"

        if result["dnssec_enabled"]:
            result["status"] = "partial"
            result["risk_level"] = "MEDIUM"
            result["findings"].append(
                (
                    "DNSSEC records are present, but cryptographic chain-of-trust "
                    "validation is not implemented"
                )
            )
        elif any(result[key] for key in ("has_dnskey", "has_rrsig", "has_ds")):
            result["status"] = "partial"
            result["risk_level"] = "MEDIUM"
            result["findings"].append(
                "DNSSEC record set is incomplete; chain-of-trust status is unknown"
            )
        else:
            result["status"] = "complete"
            result["risk_level"] = "HIGH"
            result["chain_status"] = "dnssec_not_observed"
            result["findings"].append("No DNSKEY, RRSIG, or DS records were observed")
            result["mitre_ttps"].extend(["T1584.002", "T1557"])

        self._cache[domain] = result
        return result

    def detect_dns_tunneling(self, queries: List[str]) -> Dict:
        score = 0.0
        findings = []
        for query in queries:
            subdomain = query.split(".")[0] if "." in query else query
            entropy = self._entropy(subdomain)
            if entropy > 3.5:
                score += 0.3
                findings.append(
                    f"High entropy subdomain: {subdomain} (H={entropy:.2f})"
                )
        if any(len(query.split(".")[0]) > 40 for query in queries):
            score += 0.4
            findings.append("Long subdomain labels detected")
        if len(queries) > 100:
            score += 0.3
            findings.append(f"High query volume: {len(queries)}")
        return {
            "technique": "T1071.004",
            "score": min(score, 1.0),
            "detected": score > 0.5,
            "findings": findings,
        }

    def _entropy(self, value: str) -> float:
        if not value:
            return 0.0
        frequencies = {}
        for character in value:
            frequencies[character] = frequencies.get(character, 0) + 1
        return -sum(
            (frequency / len(value)) * math.log2(frequency / len(value))
            for frequency in frequencies.values()
        )
