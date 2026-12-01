"""Known-answer and invariant checks for supported circuits."""

from __future__ import annotations

from .models import AlgorithmPlan, ExecutionResult


class QuantumVerificationError(ValueError):
    """Raised when measured results violate a circuit's expected invariants."""


def verify_result(plan: AlgorithmPlan, result: ExecutionResult) -> None:
    if result.execution_mode == "simulator" and result.metadata.get("hardware_execution"):
        raise QuantumVerificationError("Simulator result incorrectly marked as hardware execution.")
    if not result.counts or sum(result.counts.values()) != result.shots:
        raise QuantumVerificationError(
            "Result counts are empty or do not sum to the requested shots."
        )

    if plan.algorithm == "bell_state":
        invalid = [
            outcome
            for outcome, count in result.counts.items()
            if count and outcome.replace(" ", "") not in {"00", "11"}
        ]
        if invalid:
            raise QuantumVerificationError(
                f"Bell-state correlation invariant failed for outcomes: {invalid}"
            )

    if plan.algorithm == "qrng":
        expected_width = int(plan.parameters["bits"])
        invalid = [
            outcome
            for outcome in result.counts
            if len(outcome.replace(" ", "")) != expected_width
        ]
        if invalid:
            raise QuantumVerificationError("QRNG result contains a malformed bitstring.")
        # A simulator's pseudo-random output is not a certified entropy source.
