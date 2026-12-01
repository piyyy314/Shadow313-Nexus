"""Command-line interface for the isolated quantum subsystem."""

from __future__ import annotations

import argparse
import json
import sys


def main() -> int:
    parser = argparse.ArgumentParser(prog="shadow313-quantum")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("status", help="Show local quantum subsystem availability")
    plan_parser = subparsers.add_parser("plan", help="Inspect a supported natural-language goal")
    plan_parser.add_argument("goal")
    run_parser = subparsers.add_parser("run", help="Execute a supported goal on local Aer")
    run_parser.add_argument("goal")
    run_parser.add_argument("--shots", type=int, default=1024)
    args = parser.parse_args()

    try:
        from .engine import QuantumThoughtEngine
        from .orchestrator import QuantumOrchestrator

        if args.command == "status":
            try:
                import qiskit
                import qiskit_aer
                qiskit_status = (
                    f"available (Qiskit {qiskit.__version__}, "
                    f"Aer {qiskit_aer.__version__})"
                )
            except ImportError:
                qiskit_status = "not installed; install shadow313-nexus[quantum]"
            print(json.dumps({
                "service": "shadow313-quantum",
                "mode": "local-first",
                "telemetry": "disabled",
                "local_simulator": qiskit_status,
                "cloud_backends": "not configured",
            }, indent=2))
            return 0

        engine = QuantumThoughtEngine()
        plan = engine.plan(args.goal)
        if args.command == "plan":
            print(json.dumps({
                "goal": plan.goal,
                "algorithm": plan.algorithm,
                "circuit_kind": plan.circuit_kind,
                "parameters": plan.parameters,
                "explanation": plan.explanation,
                "status": plan.implementation_status,
            }, indent=2))
            return 0

        result = QuantumOrchestrator().execute(plan, shots=args.shots)
        print(json.dumps({
            "algorithm": plan.algorithm,
            "backend": result.backend,
            "execution_mode": result.execution_mode,
            "hardware_execution": False,
            "shots": result.shots,
            "counts": result.counts,
            "job_id": result.job_id,
        }, indent=2))
        return 0
    except (RuntimeError, ValueError) as exc:
        print(f"shadow313-quantum: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
