"""SOAR action primitives with fail-closed execution semantics.

No response action is reported as successful unless an explicitly registered,
trusted adapter confirms completion. Dry-run mode is the safe default.
"""
from __future__ import annotations

import copy
import time
import uuid
from collections.abc import Callable
from typing import Any


Adapter = Callable[[dict[str, Any]], dict[str, Any]]


class SOARActions:
    """Atomic SOAR actions; dry-run by default and fail-closed in live mode."""

    def __init__(
        self,
        dry_run: bool = True,
        adapters: dict[str, Adapter] | None = None,
    ) -> None:
        self.dry_run = dry_run
        self.action_log: list[dict[str, Any]] = []
        self._adapters: dict[str, Adapter] = {}
        for name, adapter in (adapters or {}).items():
            self.register_adapter(name, adapter)

    def register_adapter(self, action_name: str, adapter: Adapter) -> None:
        """Register a trusted integration adapter for one action."""
        if not isinstance(action_name, str) or not action_name.strip():
            raise ValueError("action_name must be a non-empty string")
        if not callable(adapter):
            raise TypeError("adapter must be callable")
        self._adapters[action_name] = adapter

    def block_ip(
        self, ip: str, reason: str = "threat_detected", duration_hours: int = 24
    ) -> dict[str, Any]:
        return self._execute(
            "block_ip",
            {"ip": ip, "reason": reason, "duration_hours": duration_hours},
        )

    def disable_account(
        self, account_id: str, reason: str = "compromise_suspected"
    ) -> dict[str, Any]:
        return self._execute(
            "disable_account", {"account_id": account_id, "reason": reason}
        )

    def isolate_host(
        self, host_id: str, method: str = "network_quarantine"
    ) -> dict[str, Any]:
        return self._execute(
            "isolate_host", {"host_id": host_id, "method": method}
        )

    def force_mfa(self, account_id: str) -> dict[str, Any]:
        return self._execute("force_mfa", {"account_id": account_id})

    def rotate_credentials(
        self, account_id: str, credential_type: str = "password"
    ) -> dict[str, Any]:
        return self._execute(
            "rotate_credentials",
            {"account_id": account_id, "type": credential_type},
        )

    def create_ticket(
        self, title: str, severity: str, description: str
    ) -> dict[str, Any]:
        return self._execute(
            "create_ticket",
            {"title": title, "severity": severity, "description": description},
        )

    def notify_soc(
        self, message: str, channel: str = "slack", severity: str = "HIGH"
    ) -> dict[str, Any]:
        return self._execute(
            "notify_soc",
            {"message": message, "channel": channel, "severity": severity},
        )

    def capture_forensics(
        self, host_id: str, artifacts: list[str] | None = None
    ) -> dict[str, Any]:
        return self._execute(
            "capture_forensics",
            {"host_id": host_id, "artifacts": artifacts or ["memory", "logs", "network"]},
        )

    def block_c2(self, domain: str, ip: str | None = None) -> dict[str, Any]:
        return self._execute("block_c2", {"domain": domain, "ip": ip})

    def deploy_honeytoken(
        self, location: str, token_type: str = "credential"
    ) -> dict[str, Any]:
        return self._execute(
            "deploy_honeytoken", {"location": location, "type": token_type}
        )

    def restore_from_backup(
        self, host_id: str, backup_id: str | None = None
    ) -> dict[str, Any]:
        return self._execute(
            "restore_from_backup",
            {"host_id": host_id, "backup_id": backup_id or "latest"},
        )

    def _execute(self, action_name: str, params: dict[str, Any]) -> dict[str, Any]:
        """Execute only through an explicitly registered adapter."""
        base = {
            "action_id": f"ACT-{uuid.uuid4().hex[:8].upper()}",
            "action": action_name,
            "params": copy.deepcopy(params),
            "timestamp": time.time(),
            "dry_run": self.dry_run,
        }

        if self.dry_run:
            result = {
                **base,
                "status": "simulated",
                "reason": "dry_run_enabled; no external operation was attempted",
            }
        else:
            adapter = self._adapters.get(action_name)
            if adapter is None:
                result = {
                    **base,
                    "status": "not_configured",
                    "reason": "No trusted adapter is registered for this action",
                }
            else:
                try:
                    adapter_result = adapter(copy.deepcopy(params))
                except Exception as exc:
                    result = {
                        **base,
                        "status": "failed",
                        "reason": f"Adapter execution failed: {type(exc).__name__}",
                    }
                else:
                    if not isinstance(adapter_result, dict):
                        result = {
                            **base,
                            "status": "failed",
                            "reason": "Adapter returned a non-dictionary result",
                        }
                    elif str(adapter_result.get("status", "")).lower() == "completed":
                        result = {**adapter_result, **base, "status": "completed"}
                    else:
                        adapter_status = str(adapter_result.get("status", "")).lower()
                        result = {
                            **adapter_result,
                            **base,
                            "status": adapter_status
                            if adapter_status in {"failed", "pending", "not_configured"}
                            else "failed",
                            "reason": adapter_result.get(
                                "reason", "Adapter did not explicitly confirm completion"
                            ),
                        }

        self.action_log.append(result)
        return copy.deepcopy(result)

    def get_log(self) -> list[dict[str, Any]]:
        """Return a defensive copy of the local execution log."""
        return copy.deepcopy(self.action_log)

    def status(self) -> dict[str, Any]:
        """Summarize invocation outcomes without implying simulated actions ran."""
        counts: dict[str, int] = {}
        for item in self.action_log:
            status = str(item.get("status", "unknown"))
            counts[status] = counts.get(status, 0) + 1
        return {
            "action_invocations": len(self.action_log),
            "action_types": sorted({item["action"] for item in self.action_log}),
            "outcomes": counts,
        }
