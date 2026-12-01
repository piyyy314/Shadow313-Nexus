"""Known-answer and invariant checks for supported circuits."""

from __future__ import annotations

import math

from .models import AlgorithmPlan, ExecutionResult


class QuantumVerificationError(ValueError):
    """Raised when measured results violate a circuit's expected invariants."""


def verify_result(plan: AlgorithmPlan, result: ExecutionResult) -> None:
    hardware_flag = result.metadata.get("hardware_execution")
    if hardware_flag is not None and not isinstance(hardware_flag, bool):
        raise QuantumVerificationError("hardware_execution metadata must be a boolean.")
    simulator_flag = result.metadata.get("simulator")
    if simulator_flag is not None and not isinstance(simulator_flag, bool):
        raise QuantumVerificationError("simulator metadata must be a boolean.")
    if result.execution_mode == "simulator" and simulator_flag is False:
        raise QuantumVerificationError(
            "Simulator execution mode conflicts with simulator metadata."
        )
    if result.execution_mode != "simulator" and simulator_flag is True:
        raise QuantumVerificationError(
            "Non-simulator execution conflicts with simulator metadata."
        )
    if result.execution_mode == "simulator" and hardware_flag is True:
        raise QuantumVerificationError(
            "Simulator result incorrectly marked as hardware execution."
        )
    if not result.counts:
        raise QuantumVerificationError("Result counts are empty.")
    if result.shots < 1 or any(
        not isinstance(count, int) or count < 0 for count in result.counts.values()
    ):
        raise QuantumVerificationError(
            "Result counts must be non-negative integer samples."
        )
    if sum(result.counts.values()) != result.shots:
        raise QuantumVerificationError(
            "Result counts do not sum to the requested shots."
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
        normalized: dict[str, int] = {}
        for outcome, count in result.counts.items():
            key = outcome.replace(" ", "")
            normalized[key] = normalized.get(key, 0) + count
        invalid = [
            outcome
            for outcome in normalized
            if len(outcome) != expected_width or set(outcome) - {"0", "1"}
        ]
        if invalid:
            raise QuantumVerificationError(
                "QRNG result contains a malformed bitstring."
            )

        # NIST-style monobit sanity check per bit. This detects gross bias only;
        # it is not an entropy estimate, certification, or proof of true randomness.
        if result.shots < 128:
            raise QuantumVerificationError(
                "QRNG statistical sanity checks require at least 128 samples."
            )
        for bit_index in range(expected_width):
            ones = sum(
                count for outcome, count in normalized.items()
                if outcome[bit_index] == "1"
            )
            z_score = abs(2 * ones - result.shots) / math.sqrt(result.shots)
            if z_score > 5.0:
                raise QuantumVerificationError(
                    f"QRNG bit position {bit_index} failed the "
                    "monobit bias sanity check."
                )

        # Pairwise 2-bit chi-square checks detect gross inter-bit correlation.
        # The expected cell count is >= 5 because the sample floor is 128.
        for left in range(expected_width):
            for right in range(left + 1, expected_width):
                observed = [0, 0, 0, 0]
                for outcome, count in normalized.items():
                    cell = (int(outcome[left]) << 1) | int(outcome[right])
                    observed[cell] += count
                expected = result.shots / 4
                chi_square = sum(
                    (value - expected) ** 2 / expected for value in observed
                )
                if chi_square > 25.0:
                    raise QuantumVerificationError(
                        f"QRNG bit positions {left} and {right} failed the pairwise "
                        "correlation sanity check."
                    )
