"""Layer 9 — Behavioral Subprocess Runtime Monitor (/proc TCP/UDP, DoH TCP/443 & Audit Hook)."""
from __future__ import annotations

import json
import socket
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DOH_RESOLVER_IPS: frozenset[str] = frozenset({
    "8.8.8.8", "8.8.4.4",
    "1.1.1.1", "1.0.0.1",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "94.140.14.14", "94.140.15.15",
    "185.228.168.9", "185.228.169.9",
    "76.76.19.19", "76.223.122.150",
})

DEFAULT_SYSCALL_DENYLIST: tuple[str, ...] = (
    "ptrace", "mount", "sendto", "sendmsg", "connect", "clone", "setuid",
)


@dataclass
class MonitorConfig:
    poll_interval_ms: int = 500
    allowed_remote_ips: frozenset[str] = frozenset({"127.0.0.1"})
    allowed_paths: tuple[str, ...] = ("/tmp", "/usr", "/lib")
    max_rss_mb: int = 512
    syscall_denylist: tuple[str, ...] = DEFAULT_SYSCALL_DENYLIST
    audit_log_path: Path | None = None


def parse_proc_net_hex_endpoint(hex_endpoint: str) -> tuple[str, int]:
    """Decode Linux /proc/net/tcp or /proc/net/udp little-endian hex IP:PORT."""
    ip_hex, port_hex = hex_endpoint.strip().split(":", 1)
    port = int(port_hex, 16)
    if len(ip_hex) == 8:
        packed = struct.pack("<I", int(ip_hex, 16))
        return socket.inet_ntoa(packed), port
    return ip_hex, port


@dataclass
class RuntimeMonitor:
    config: MonitorConfig = field(default_factory=MonitorConfig)
    violations: list[dict[str, Any]] = field(default_factory=list)

    def _record(self, rule_id: str, severity: str, detail: str, meta: dict[str, Any] | None = None) -> dict[str, Any]:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "rule_id": rule_id,
            "severity": severity,
            "detail": detail,
            "metadata": meta or {},
        }
        self.violations.append(entry)
        if self.config.audit_log_path:
            self.config.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.config.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def inspect_connection(self, proto: str, remote_ip: str, remote_port: int) -> dict[str, Any] | None:
        if remote_ip in self.config.allowed_remote_ips or remote_ip == "0.0.0.0":
            return None
        if proto.lower() == "tcp" and remote_port == 443 and remote_ip in DOH_RESOLVER_IPS:
            return self._record(
                "SUSPECTED_DOH_EXFILTRATION",
                "CRITICAL",
                f"Outbound TCP/443 to known DoH resolver {remote_ip}:{remote_port}",
                {"protocol": "tcp", "remote_ip": remote_ip, "remote_port": remote_port},
            )
        if proto.lower() == "udp" and remote_port == 53:
            return self._record(
                "UNEXPECTED_UDP_DNS",
                "HIGH",
                f"Unexpected direct UDP/53 query to {remote_ip}",
                {"protocol": "udp", "remote_ip": remote_ip, "remote_port": remote_port},
            )
        return self._record(
            "UNEXPECTED_OUTBOUND_SOCKET",
            "HIGH",
            f"Outbound {proto.upper()} connection to unallowlisted endpoint {remote_ip}:{remote_port}",
            {"protocol": proto, "remote_ip": remote_ip, "remote_port": remote_port},
        )

    def inspect_proc_net_table(self, proc_net_text: str, proto: str = "tcp") -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for idx, line in enumerate(proc_net_text.strip().splitlines()):
            if idx == 0 or not line.strip():
                continue
            cols = line.split()
            if len(cols) < 3:
                continue
            rem_ip, rem_port = parse_proc_net_hex_endpoint(cols[2])
            v = self.inspect_connection(proto, rem_ip, rem_port)
            if v:
                found.append(v)
        return found

    def inspect_open_path(self, target_path: str) -> dict[str, Any] | None:
        if any(target_path.startswith(prefix) for prefix in self.config.allowed_paths):
            return None
        return self._record(
            "UNEXPECTED_FD_PATH",
            "HIGH",
            f"Subprocess opened path outside sandbox allowlist: {target_path}",
            {"path": target_path},
        )
