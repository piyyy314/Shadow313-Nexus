""""Evidence-driven, scope-gated red/purple-team orchestration.

No attack commands are embedded here. A deployment must inject an approved
executor and telemetry query adapter. Missing adapters are never success.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class EngagementAuthorization:
    engagement_id: str
    approved_by: str
    targets: frozenset[str]
    expires_at: datetime
    authorization_ref: str

    def permits(self, target: str, now: datetime | None = None) -> bool:
        now = now or datetime.now(UTC)
        if self.expires_at.tzinfo is None:
            return False
        return bool(
            self.engagement_id.strip()
            and self.approved_by.strip()
            and self.authorization_ref.strip()
            and target in self.targets
            and now < self.expires_at.astimezone(UTC)
        )


@dataclass(frozen=True)
class AtomicTestSpec:
    test_id: str
    name: str
    technique_id: str
    platform: str
    risk: str = "low"


# Metadata only. Execution is delegated to a separately reviewed adapter.
TEST_CATALOG: dict[str, AtomicTestSpec] = {
    "T1059.001-validation": AtomicTestSpec(
        "T1059.001-validation", "PowerShell execution telemetry validation",
        "T1059.001", "windows"
    ),
    "T1110-validation": AtomicTestSpec(
        "T1110-validation", "Authentication failure telemetry validation",
        "T1110", "cross-platform"
    ),
    "T1078-validation": AtomicTestSpec(
        "T1078-validation", "Valid account use telemetry validation",
        "T1078", "cross-platform"
    ),
}

Executor = Callable[[AtomicTestSpec, str, EngagementAuthorization], dict[str, Any]]
DetectionQuery = Callable[[list[str], str], dict[str, Any]]


class AtomicChain:
    """Run approved tests and measure detection using collected evidence."""

    name = "atomicchain"
    version = "7.0.0"
    category = "purple_team"
    description = "Scope-gated adversary emulation with evidence-based detection validation"

    def __init__(
        self, ctx: Any = None, *, executor: Executor | None = None,
        detection_query: DetectionQuery | None = None,
        catalog: dict[str, AtomicTestSpec] | None = None,
    ) -> None:
        self.ctx = ctx
        self.executor = executor
        self.detection_query = detection_query
        self.catalog = dict(catalog or TEST_CATALOG)
        self._initialized = False

    def initialize(self) -> bool:
        self._initialized = True
        return True

    def status(self) -> dict[str, Any]:
        return {
            "name": self.name, "version": self.version, "category": self.category,
            "initialized": self._initialized,
            "executor_configured": self.executor is not None,
            "detection_query_configured": self.detection_query is not None,
            "execution_mode": "live_adapter_required",
            "methods": ["run_atomic", "chain_tests", "validate_detection"],
        }

    @staticmethod
    def _authorization_error(
        target: str, authorization: EngagementAuthorization | None
    ) -> str | None:
        if authorization is None:
            return "explicit_engagement_authorization_required"
        if not authorization.permits(target):
            return "target_not_authorized_or_authorization_expired"
        return None

    def run_atomic(
        self, test_id: str, target: str,
        authorization: EngagementAuthorization | None = None,
    ) -> dict[str, Any]:
        spec = self.catalog.get(test_id)
        if spec is None:
            return {"tool": self.name, "status": "rejected", "reason": "unknown_test_id"}
        denied = self._authorization_error(target, authorization)
        if denied:
            return {"tool": self.name, "status": "rejected", "reason": denied}
        if self.executor is None:
            return {
                "tool": self.name, "status": "not_configured",
                "reason": "approved_red_team_executor_adapter_not_configured",
                "test_id": test_id, "target": target,
            }
        try:
            result = self.executor(spec, target, authorization)  # type: ignore[arg-type]
        except Exception as exc:
            return {
                "tool": self.name, "status": "failed", "reason": "executor_exception",
                "error_type": type(exc).__name__, "test_id": test_id, "target": target,
            }
        if not isinstance(result, dict) or result.get("status") != "completed":
            return {
                "tool": self.name, "status": "failed",
                "reason": "executor_did_not_confirm_completion",
                "test_id": test_id, "target": target,
            }
        evidence_ids = result.get("evidence_ids")
        if not isinstance(evidence_ids, list) or not evidence_ids or not all(
            isinstance(item, str) and item.strip() for item in evidence_ids
        ):
            return {
                "tool": self.name, "status": "failed",
                "reason": "executor_returned_no_valid_evidence_ids",
                "test_id": test_id, "target": target,
            }
        return {
            "tool": self.name, "status": "completed", "test_id": test_id,
            "technique_id": spec.technique_id, "target": target,
            "engagement_id": authorization.engagement_id,  # type: ignore[union-attr]
            "evidence_ids": evidence_ids, "executor_ref": result.get("executor_ref"),
        }

    def validate_detection(
        self, execution: dict[str, Any], target: str,
        authorization: EngagementAuthorization | None = None,
    ) -> dict[str, Any]:
        denied = self._authorization_error(target, authorization)
        if denied:
            return {"status": "rejected", "reason": denied}
        if execution.get("status") != "completed" or execution.get("target") != target:
            return {"status": "rejected", "reason": "completed_execution_for_target_required"}
        if self.detection_query is None:
            return {
                "status": "not_configured",
                "reason": "defensive_telemetry_query_adapter_not_configured",
                "evidence_ids": execution.get("evidence_ids", []),
            }
        try:
            result = self.detection_query(execution["evidence_ids"], target)
        except Exception as exc:
            return {
                "status": "failed", "reason": "detection_query_exception",
                "error_type": type(exc).__name__,
            }
        if not isinstance(result, dict) or not isinstance(
            result.get("detected_techniques"), list
        ):
            return {"status": "failed", "reason": "invalid_detection_query_response"}
        technique = execution["technique_id"]
        detected = technique in result["detected_techniques"]
        return {
            "status": "detected" if detected else "not_detected",
            "technique_id": technique, "evidence_ids": execution["evidence_ids"],
            "alert_ids": result.get("alert_ids", []),
            "detection_latency_seconds": result.get("detection_latency_seconds"),
            "coverage_pass": detected,
        }

    def chain_tests(
        self, test_ids: list[str], target: str,
        authorization: EngagementAuthorization | None = None,
    ) -> dict[str, Any]:
        if not isinstance(test_ids, list) or not test_ids:
            return {
                "tool": self.name, "status": "rejected",
                "reason": "non_empty_test_ids_required",
            }
        executions: list[dict[str, Any]] = []
        validations: list[dict[str, Any]] = []
        for test_id in test_ids:
            execution = self.run_atomic(test_id, target, authorization)
            executions.append(execution)
            if execution.get("status") != "completed":
                break
            validations.append(self.validate_detection(execution, target, authorization))
            if validations[-1].get("status") in {"failed", "rejected"}:
                break
        all_executed = len(executions) == len(test_ids) and all(
            item.get("status") == "completed" for item in executions
        )
        all_detected = all_executed and len(validations) == len(test_ids) and all(
            item.get("status") == "detected" for item in validations
        )
        return {
            "tool": self.name, "status": "completed" if all_executed else "incomplete",
            "target": target, "executions": executions, "validations": validations,
            "detection_validation": "pass" if all_detected else "fail_or_incomplete",
        }

    def __repr__(self) -> str:
        return f"AtomicChain(initialized={self._initialized})"
