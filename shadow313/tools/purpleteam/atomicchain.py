"""Evidence-driven, scope-gated red/purple-team orchestration.

No attack commands are embedded here. A deployment must inject an approved
authorization verifier, executor, and telemetry query adapter. Missing
adapters are never success.
"""

from __future__ import annotations

import hashlib
import json
import math
import uuid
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
        if (
            not isinstance(target, str)
            or not target
            or target != target.strip()
            or not isinstance(self.targets, frozenset)
            or not all(
                isinstance(item, str) and item and item == item.strip() for item in self.targets
            )
            or not isinstance(self.expires_at, datetime)
            or self.expires_at.tzinfo is None
            or self.expires_at.utcoffset() is None
            or not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            return False
        return bool(
            isinstance(self.engagement_id, str)
            and self.engagement_id.strip()
            and isinstance(self.approved_by, str)
            and self.approved_by.strip()
            and isinstance(self.authorization_ref, str)
            and self.authorization_ref.strip()
            and target in self.targets
            and now.astimezone(UTC) < self.expires_at.astimezone(UTC)
        )


@dataclass(frozen=True)
class AtomicTestSpec:
    test_id: str
    name: str
    technique_id: str
    platform: str
    risk: str = "low"


TEST_CATALOG: dict[str, AtomicTestSpec] = {
    "T1059.001-validation": AtomicTestSpec(
        test_id="T1059.001-validation",
        name="PowerShell execution telemetry validation",
        technique_id="T1059.001",
        platform="windows",
    ),
    "T1110-validation": AtomicTestSpec(
        test_id="T1110-validation",
        name="Authentication failure telemetry validation",
        technique_id="T1110",
        platform="cross-platform",
    ),
    "T1078-validation": AtomicTestSpec(
        test_id="T1078-validation",
        name="Valid account use telemetry validation",
        technique_id="T1078",
        platform="cross-platform",
    ),
}

AuthorizationVerifier = Callable[[EngagementAuthorization], bool]
Executor = Callable[
    [AtomicTestSpec, str, EngagementAuthorization],
    dict[str, Any],
]
DetectionQuery = Callable[[list[str], str], dict[str, Any]]


class AtomicChain:
    """Run approved tests and measure detection using collected evidence."""

    name = "atomicchain"
    version = "7.2.0"
    category = "purple_team"
    description = "Scope-gated adversary emulation with evidence-based detection validation"

    def __init__(
        self,
        ctx: Any = None,
        *,
        authorization_verifier: AuthorizationVerifier | None = None,
        executor: Executor | None = None,
        detection_query: DetectionQuery | None = None,
        evidence_ledger: Any = None,
        bind_receipt_issuer: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        receipt_verifier: Callable[[dict[str, Any]], bool] | None = None,
        catalog: dict[str, AtomicTestSpec] | None = None,
    ) -> None:
        self.ctx = ctx
        self.authorization_verifier = authorization_verifier
        self.executor = executor
        self.detection_query = detection_query
        self.evidence_ledger = evidence_ledger
        self.bind_receipt_issuer = bind_receipt_issuer
        self.receipt_verifier = receipt_verifier
        self.catalog = dict(catalog or TEST_CATALOG)
        self._initialized = False

    def initialize(self) -> bool:
        self._initialized = True
        return True

    def status(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "category": self.category,
            "initialized": self._initialized,
            "authorization_verifier_configured": (self.authorization_verifier is not None),
            "executor_configured": self.executor is not None,
            "detection_query_configured": self.detection_query is not None,
            "evidence_ledger_configured": self.evidence_ledger is not None,
            "bind_receipt_issuer_configured": self.bind_receipt_issuer is not None,
            "receipt_verifier_configured": self.receipt_verifier is not None,
            "durable_execution_ticket_store_configured": (
                self.evidence_ledger is not None
                and callable(getattr(self.evidence_ledger, "issue_execution_ticket", None))
                and callable(getattr(self.evidence_ledger, "consume_execution_ticket", None))
            ),
            "execution_mode": "live_adapter_required",
            "methods": ["run_atomic", "chain_tests", "validate_detection"],
        }

    def _commit_evidence_record(
        self,
        *,
        engagement_id: str,
        execution_id: str,
        evidence_id: str,
        evidence_type: str,
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        if (
            self.evidence_ledger is None
            or self.bind_receipt_issuer is None
            or self.receipt_verifier is None
        ):
            raise RuntimeError("durable_signed_evidence_adapters_not_configured")
        evidence_json = json.dumps(
            evidence,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        commitment = {
            "engagement_id": engagement_id,
            "execution_id": execution_id,
            "evidence_id": evidence_id,
            "evidence_type": evidence_type,
            "evidence_sha3_256": hashlib.sha3_256(evidence_json.encode("utf-8")).hexdigest(),
        }
        receipt = self.bind_receipt_issuer(commitment)
        stored = self.evidence_ledger.append(
            engagement_id=engagement_id,
            execution_id=execution_id,
            evidence_id=evidence_id,
            evidence_type=evidence_type,
            evidence=evidence,
            bind_receipt=receipt,
            receipt_verifier=self.receipt_verifier,
        )
        if not isinstance(stored, dict) or stored.get("status") != "committed":
            raise RuntimeError("evidence_ledger_did_not_confirm_commit")
        return stored

    def _authorization_error(
        self,
        target: str,
        authorization: EngagementAuthorization | None,
    ) -> str | None:
        if authorization is None:
            return "explicit_engagement_authorization_required"
        if not authorization.permits(target):
            return "target_not_authorized_or_authorization_expired"
        if self.authorization_verifier is None:
            return "trusted_authorization_verifier_not_configured"
        try:
            if self.authorization_verifier(authorization) is not True:
                return "engagement_authorization_not_verified"
        except Exception:
            return "engagement_authorization_verification_failed"
        return None

    def run_atomic(
        self,
        test_id: str,
        target: str,
        authorization: EngagementAuthorization | None = None,
    ) -> dict[str, Any]:
        spec = self.catalog.get(test_id) if isinstance(test_id, str) else None
        if spec is None:
            return {
                "tool": self.name,
                "status": "rejected",
                "reason": "unknown_test_id",
            }

        denied = self._authorization_error(target, authorization)
        if denied:
            return {
                "tool": self.name,
                "status": "rejected",
                "reason": denied,
            }
        if self.executor is None:
            return {
                "tool": self.name,
                "status": "not_configured",
                "reason": "approved_red_team_executor_adapter_not_configured",
                "test_id": test_id,
                "target": target,
            }
        if (
            self.evidence_ledger is None
            or self.bind_receipt_issuer is None
            or self.receipt_verifier is None
        ):
            return {
                "tool": self.name,
                "status": "not_configured",
                "reason": "durable_evidence_ledger_and_trusted_313_bind_adapters_required",
                "test_id": test_id,
                "target": target,
            }

        try:
            result = self.executor(spec, target, authorization)  # type: ignore[arg-type]
        except Exception as exc:
            return {
                "tool": self.name,
                "status": "failed",
                "reason": "executor_exception",
                "error_type": type(exc).__name__,
                "test_id": test_id,
                "target": target,
            }

        if not isinstance(result, dict) or result.get("status") != "completed":
            return {
                "tool": self.name,
                "status": "failed",
                "reason": "executor_did_not_confirm_completion",
                "test_id": test_id,
                "target": target,
            }

        evidence_ids = result.get("evidence_ids")
        if (
            not isinstance(evidence_ids, list)
            or not evidence_ids
            or len(evidence_ids) > 500
            or not all(
                isinstance(item, str) and item and item == item.strip() for item in evidence_ids
            )
            or len(set(evidence_ids)) != len(evidence_ids)
        ):
            return {
                "tool": self.name,
                "status": "failed",
                "reason": "executor_returned_no_valid_evidence_ids",
                "test_id": test_id,
                "target": target,
            }

        executor_ref = result.get("executor_ref")
        if not isinstance(executor_ref, str) or not executor_ref.strip():
            return {
                "tool": self.name,
                "status": "failed",
                "reason": "executor_run_reference_required",
                "test_id": test_id,
                "target": target,
            }
        if authorization is None:
            return {
                "tool": self.name,
                "status": "rejected",
                "reason": "explicit_engagement_authorization_required",
            }

        evidence_records = result.get("evidence_records")
        if (
            not isinstance(evidence_records, list)
            or not evidence_records
            or len(evidence_records) != len(evidence_ids)
            or not all(
                isinstance(item, dict) and isinstance(item.get("evidence_id"), str)
                for item in evidence_records
            )
            or {item["evidence_id"] for item in evidence_records} != set(evidence_ids)
        ):
            return {
                "tool": self.name,
                "status": "failed",
                "reason": "executor_must_return_evidence_records_for_every_evidence_id",
                "test_id": test_id,
                "target": target,
            }
        execution_id = str(uuid.uuid4())
        committed_evidence: list[dict[str, Any]] = []
        try:
            for evidence_record in evidence_records:
                if (
                    not isinstance(evidence_record, dict)
                    or not isinstance(evidence_record.get("evidence"), dict)
                    or evidence_record.get("evidence_id") not in evidence_ids
                    or not isinstance(evidence_record.get("evidence_type"), str)
                ):
                    raise ValueError("invalid_evidence_record")
                committed_evidence.append(
                    self._commit_evidence_record(
                        engagement_id=authorization.engagement_id,
                        execution_id=execution_id,
                        evidence_id=evidence_record["evidence_id"],
                        evidence_type=evidence_record["evidence_type"],
                        evidence={
                            "authorization_ref": authorization.authorization_ref,
                            "target": target,
                            "test_id": test_id,
                            "technique_id": spec.technique_id,
                            "executor_ref": executor_ref,
                            "executor_evidence": evidence_record["evidence"],
                        },
                    )
                )
        except Exception as exc:
            return {
                "tool": self.name,
                "status": "incomplete",
                "reason": "durable_signed_evidence_commit_failed",
                "error_type": type(exc).__name__,
                "execution_id": execution_id,
                "committed_evidence": committed_evidence,
            }

        try:
            ticket = self.evidence_ledger.issue_execution_ticket(
                execution_id=execution_id,
                engagement_id=authorization.engagement_id,
                target=target,
                test_id=test_id,
                technique_id=spec.technique_id,
                authorization_ref=authorization.authorization_ref,
                executor_ref=executor_ref,
                evidence_ids=list(evidence_ids),
                expires_at=authorization.expires_at,
            )
            if not isinstance(ticket, dict) or ticket.get("status") != "issued":
                raise RuntimeError("durable_execution_ticket_not_confirmed")
        except Exception as exc:
            return {
                "tool": self.name,
                "status": "incomplete",
                "reason": "durable_execution_ticket_issue_failed",
                "error_type": type(exc).__name__,
                "execution_id": execution_id,
                "committed_evidence": committed_evidence,
            }

        return {
            "tool": self.name,
            "status": "completed",
            "execution_id": execution_id,
            "test_id": test_id,
            "technique_id": spec.technique_id,
            "target": target,
            "engagement_id": authorization.engagement_id,
            "authorization_ref": authorization.authorization_ref,
            "evidence_ids": list(evidence_ids),
            "committed_evidence": committed_evidence,
            "execution_ticket": ticket,
            "executor_ref": executor_ref,
        }

    def validate_detection(
        self,
        execution: dict[str, Any],
        target: str,
        authorization: EngagementAuthorization | None = None,
    ) -> dict[str, Any]:
        denied = self._authorization_error(target, authorization)
        if denied:
            return {"status": "rejected", "reason": denied}
        if not isinstance(execution, dict):
            return {
                "status": "rejected",
                "reason": "completed_execution_for_target_required",
            }

        execution_id = execution.get("execution_id")
        if not isinstance(execution_id, str):
            return {
                "status": "rejected",
                "reason": "execution_not_issued_by_this_coordinator",
            }
        test_id = execution.get("test_id")
        technique_id = execution.get("technique_id")
        engagement_id = execution.get("engagement_id")
        authorization_ref = execution.get("authorization_ref")
        executor_ref = execution.get("executor_ref")
        evidence_ids = execution.get("evidence_ids")
        if (
            execution.get("status") != "completed"
            or execution.get("tool") != self.name
            or execution.get("target") != target
            or not isinstance(test_id, str)
            or not isinstance(technique_id, str)
            or not isinstance(engagement_id, str)
            or not isinstance(evidence_ids, list)
            or len(evidence_ids) > 500
            or authorization is None
            or authorization.engagement_id != engagement_id
            or authorization.authorization_ref != authorization_ref
            or not isinstance(executor_ref, str)
            or not executor_ref
            or executor_ref != executor_ref.strip()
            or not all(isinstance(item, str) and item for item in evidence_ids)
        ):
            return {"status": "rejected", "reason": "execution_context_mismatch"}

        if self.detection_query is None:
            return {
                "status": "not_configured",
                "reason": "defensive_telemetry_query_adapter_not_configured",
                "evidence_ids": list(evidence_ids),
            }

        try:
            consumed_ticket = self.evidence_ledger.consume_execution_ticket(
                execution_id=execution_id,
                engagement_id=engagement_id,
                target=target,
                test_id=test_id,
                technique_id=technique_id,
                authorization_ref=authorization_ref,
                executor_ref=executor_ref,
                evidence_ids=evidence_ids,
            )
            if not isinstance(consumed_ticket, dict) or consumed_ticket.get("status") != "consumed":
                raise RuntimeError("durable_execution_ticket_consumption_not_confirmed")
        except Exception as exc:
            return {
                "status": "rejected",
                "reason": "durable_execution_ticket_invalid_or_already_consumed",
                "error_type": type(exc).__name__,
            }
        try:
            result = self.detection_query(list(evidence_ids), target)
        except Exception as exc:
            return {
                "status": "failed",
                "reason": "detection_query_exception",
                "error_type": type(exc).__name__,
            }

        if not isinstance(result, dict) or not isinstance(result.get("detected_techniques"), list):
            return {
                "status": "failed",
                "reason": "invalid_detection_query_response",
            }

        detected_techniques = result["detected_techniques"]
        if (
            not all(
                isinstance(item, str) and item and item == item.strip()
                for item in detected_techniques
            )
            or len(set(detected_techniques)) != len(detected_techniques)
        ):
            return {"status": "failed", "reason": "invalid_detected_technique_evidence"}
        telemetry_source = result.get("source")
        if not isinstance(telemetry_source, str) or not telemetry_source.strip():
            return {"status": "failed", "reason": "telemetry_source_reference_required"}
        event_sources = result.get("event_sources")
        if (
            not isinstance(event_sources, list)
            or not all(
                isinstance(item, str) and item and item == item.strip()
                for item in event_sources
            )
            or len(set(event_sources)) != len(event_sources)
        ):
            return {"status": "failed", "reason": "invalid_telemetry_event_sources"}

        detected = technique_id in detected_techniques
        if detected and not event_sources:
            return {
                "status": "failed",
                "reason": "detected_technique_missing_source_system_evidence",
            }
        alert_ids = result.get("alert_ids", [])
        if (
            not isinstance(alert_ids, list)
            or not all(
                isinstance(item, str) and item and item == item.strip() for item in alert_ids
            )
            or len(set(alert_ids)) != len(alert_ids)
        ):
            return {"status": "failed", "reason": "invalid_alert_evidence"}
        if detected and not alert_ids:
            return {
                "status": "failed",
                "reason": "detected_technique_missing_alert_evidence",
            }

        latency = result.get("detection_latency_seconds")
        if latency is not None and (
            isinstance(latency, bool)
            or not isinstance(latency, (int, float))
            or not math.isfinite(latency)
            or latency < 0
        ):
            return {"status": "failed", "reason": "invalid_detection_latency"}

        try:
            detection_record = self._commit_evidence_record(
                engagement_id=engagement_id,
                execution_id=execution_id,
                evidence_id=f"detection-{execution_id}",
                evidence_type="purple_team_detection_result",
                evidence={
                    "authorization_ref": authorization.authorization_ref,
                    "target": target,
                    "test_id": test_id,
                    "executor_ref": execution.get("executor_ref"),
                    "technique_id": technique_id,
                    "detected": detected,
                    "detected_techniques": detected_techniques,
                    "telemetry_source": telemetry_source,
                    "event_sources": event_sources,
                    "alert_ids": alert_ids,
                    "detection_latency_seconds": latency,
                    "source_evidence_ids": list(evidence_ids),
                },
            )
        except Exception as exc:
            return {
                "status": "incomplete",
                "reason": "signed_detection_evidence_commit_failed",
                "error_type": type(exc).__name__,
                "execution_id": execution_id,
            }

        return {
            "status": "detected" if detected else "not_detected",
            "detection_evidence": detection_record,
            "technique_id": technique_id,
            "evidence_ids": list(evidence_ids),
            "alert_ids": alert_ids,
            "detection_latency_seconds": latency,
            "coverage_pass": detected,
        }

    def chain_tests(
        self,
        test_ids: list[str],
        target: str,
        authorization: EngagementAuthorization | None = None,
    ) -> dict[str, Any]:
        if (
            not isinstance(test_ids, list)
            or not test_ids
            or not all(isinstance(item, str) and item for item in test_ids)
        ):
            return {
                "tool": self.name,
                "status": "rejected",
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
            if validations[-1].get("status") != "detected":
                break

        all_executed = len(executions) == len(test_ids) and all(
            item.get("status") == "completed" for item in executions
        )
        all_detected = (
            all_executed
            and len(validations) == len(test_ids)
            and all(item.get("status") == "detected" for item in validations)
        )
        return {
            "tool": self.name,
            "status": "completed" if all_executed else "incomplete",
            "target": target,
            "executions": executions,
            "validations": validations,
            "detection_validation": "pass" if all_detected else "fail_or_incomplete",
        }

    def __repr__(self) -> str:
        return f"AtomicChain(initialized={self._initialized})"
