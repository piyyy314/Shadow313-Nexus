"""Layer 12 — High-Frequency 10ms UDP DNS Exfiltration, Beacon, NXDomain & RPZ Engine."""
from __future__ import annotations

import math
import re
import statistics
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .runtime_monitor import DOH_RESOLVER_IPS, parse_proc_net_hex_endpoint


def _shannon_entropy(label: str) -> float:
    if not label:
        return 0.0
    n = len(label)
    return -sum((label.count(c) / n) * math.log2(label.count(c) / n) for c in set(label))


def analyze_dns_subdomain_entropy(fqdn: str, entropy_threshold: float = 3.45, min_label_len: int = 28) -> dict[str, Any]:
    """Detect base64/base32/hex C2 exfiltration labels without false-positiving www.google.com."""
    parts = [p for p in fqdn.strip(".").split(".") if p]
    sub_labels = parts[:-2] if len(parts) > 2 else []
    if not sub_labels:
        return {"fqdn": fqdn, "suspicious": False, "max_entropy": 0.0, "max_label_len": 0}

    longest = max(sub_labels, key=len)
    ent = round(_shannon_entropy(longest), 4)
    is_hex_payload = bool(re.fullmatch(r"[0-9a-fA-F]{32,}", longest))
    suspicious = is_hex_payload or (len(longest) >= min_label_len and ent >= entropy_threshold)
    return {
        "fqdn": fqdn,
        "suspicious": suspicious,
        "severity": "CRITICAL" if len(longest) >= 40 and suspicious else ("HIGH" if suspicious else "NONE"),
        "max_entropy": ent,
        "max_label_len": len(longest),
    }


def analyze_dns_beacon_pattern(timestamps_s: list[float], max_cv: float = 0.15) -> dict[str, Any]:
    """Detect periodic C2 check-ins via low inter-arrival coefficient of variation."""
    if len(timestamps_s) < 4:
        return {"beacon_detected": False, "cv": 1.0, "intervals": len(timestamps_s) - 1}
    ordered = sorted(timestamps_s)
    deltas = [ordered[i] - ordered[i - 1] for i in range(1, len(ordered))]
    mean_d = statistics.mean(deltas)
    if mean_d <= 0:
        return {"beacon_detected": False, "cv": 1.0, "intervals": len(deltas)}
    stdev_d = statistics.pstdev(deltas)
    cv = round(stdev_d / mean_d, 4)
    return {"beacon_detected": cv <= max_cv, "cv": cv, "mean_interval_s": round(mean_d, 3)}


def analyze_nxdomain_ratio(total_queries: int, nxdomain_count: int, threshold: float = 0.35) -> dict[str, Any]:
    if total_queries <= 0:
        return {"suspicious": False, "ratio": 0.0}
    ratio = round(nxdomain_count / total_queries, 4)
    return {"suspicious": total_queries >= 10 and ratio >= threshold, "ratio": ratio}


class RPZManager:
    """Generates BIND-compatible Response Policy Zone (RPZ) blockfiles from C2 domain feeds."""

    @staticmethod
    def build_rpz_zone(domains: list[str], zone_name: str = "rpz.shadow313.local") -> str:
        lines = [
            f"$TTL 60 ; {zone_name}",
            f"@ IN SOA localhost. root.{zone_name}. ( 2026121901 300 120 604800 60 )",
            "  IN NS localhost.",
        ]
        for dom in sorted({d.strip().lower().strip(".") for d in domains if d.strip()}):
            lines.append(f"{dom} CNAME .")
            lines.append(f"*.{dom} CNAME .")
        return "\n".join(lines) + "\n"


@dataclass
class HighFrequencyUDPMonitor:
    """10ms /proc/<pid>/net/udp polling engine catching sub-100ms fire-and-forget DNS exfil."""

    poll_interval_ms: int = 10
    allowed_resolvers: frozenset[str] = frozenset({"127.0.0.53", "127.0.0.1"})
    captured_queries: list[dict[str, Any]] = field(default_factory=list)

    def inspect_udp_snapshot(self, proc_udp_text: str) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for idx, line in enumerate(proc_udp_text.strip().splitlines()):
            if idx == 0 or not line.strip():
                continue
            cols = line.split()
            if len(cols) < 3:
                continue
            rem_ip, rem_port = parse_proc_net_hex_endpoint(cols[2])
            if rem_ip == "0.0.0.0" or rem_ip in self.allowed_resolvers:
                continue
            rec = {
                "rule_id": "DNS_DIRECT_UDP_EXFIL",
                "severity": "CRITICAL" if rem_ip not in DOH_RESOLVER_IPS else "HIGH",
                "remote_ip": rem_ip,
                "remote_port": rem_port,
            }
            self.captured_queries.append(rec)
            alerts.append(rec)
        return alerts


@dataclass
class DNSMonitor:
    udp_monitor: HighFrequencyUDPMonitor = field(default_factory=HighFrequencyUDPMonitor)

    def evaluate_domain_stream(self, fqdns: list[str], timestamps_s: list[float], nxdomains: int = 0) -> dict[str, Any]:
        entropy_hits = [r for r in (analyze_dns_subdomain_entropy(d) for d in fqdns) if r["suspicious"]]
        beacon = analyze_dns_beacon_pattern(timestamps_s)
        nx = analyze_nxdomain_ratio(len(fqdns), nxdomains)
        return {
            "suspicious": bool(entropy_hits) or beacon["beacon_detected"] or nx["suspicious"],
            "entropy_hits": entropy_hits,
            "beacon": beacon,
            "nxdomain": nx,
        }
