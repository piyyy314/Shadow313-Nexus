"""Command-line interface for the isolated, local-first quantum subsystem."""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import sys
from pathlib import Path


def _print_json(value) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, default=str))


def _run_goal(goal: str, *, backend: str, shots: int) -> int:
    from .jobs import JobStore
    from .service import QuantumService

    store = JobStore()
    job = store.create(goal, backend, shots)
    store.transition(job["job_id"], "running")
    try:
        result = QuantumService().execute(goal, backend=backend, shots=shots)
    except Exception as exc:
        store.transition(
            job["job_id"],
            "failed",
            error=f"{type(exc).__name__}: quantum execution failed",
        )
        raise
    store.transition(job["job_id"], "completed", result=result)
    _print_json({"job_id": job["job_id"], "state": "completed", **result})
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shadow313-quantum")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("status", help="Show local quantum subsystem availability")

    plan_parser = subparsers.add_parser("plan", help="Inspect a supported natural-language goal")
    plan_parser.add_argument("goal")

    for command, help_text in (
        ("run", "Execute a supported goal and create a 313 binding"),
        ("agent", "Run the autonomous quantum agent on an allowlisted goal"),
    ):
        run_parser = subparsers.add_parser(command, help=help_text)
        run_parser.add_argument("goal")
        run_parser.add_argument("--backend", default="aer")
        run_parser.add_argument("--shots", type=int, default=1024)

    subparsers.add_parser("chat", help="Start an interactive local Quantum Chat session")

    bind_parser = subparsers.add_parser("bind", help="Create a signed 313 binding for a JSON file")
    bind_parser.add_argument("payload_file", type=Path)
    bind_parser.add_argument("--output", type=Path)

    verify_parser = subparsers.add_parser("verify", help="Verify a 313 binding JSON file")
    verify_parser.add_argument("binding_file", type=Path)
    verify_parser.add_argument("--trusted-public-key", type=Path)

    history_parser = subparsers.add_parser("history", help="List local quantum jobs")
    history_parser.add_argument("--limit", type=int, default=50)

    subparsers.add_parser("config", help="Show local quantum configuration without secrets")
    return parser


def _load_trusted_public_key(path: Path) -> bytes:
    raw = path.read_bytes().strip()
    try:
        return base64.b64decode(raw, validate=True)
    except ValueError:
        return raw


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        from .engine import QuantumThoughtEngine

        if args.command == "status":
            modules = {
                name: importlib.util.find_spec(name) is not None
                for name in ("qiskit", "qiskit_aer", "pqcrypto", "keyring", "celery")
            }
            _print_json(
                {
                    "service": "shadow313-quantum",
                    "mode": "local-first",
                    "default_backend": "aer",
                    "telemetry": "disabled",
                    "modules": modules,
                    "cloud_backends": "not configured",
                }
            )
            return 0

        if args.command == "config":
            _print_json(
                {
                    "default_backend": "aer",
                    "telemetry": False,
                    "network_by_default": False,
                    "ipfs": "disabled unless explicitly configured",
                    "redis_queue_enabled": bool(os.environ.get("SHADOW313_REDIS_URL")),
                    "hardware_backends": [],
                }
            )
            return 0

        if args.command == "plan":
            plan = QuantumThoughtEngine().plan(args.goal)
            _print_json(
                {
                    "goal": plan.goal,
                    "algorithm": plan.algorithm,
                    "circuit_kind": plan.circuit_kind,
                    "parameters": plan.parameters,
                    "explanation": plan.explanation,
                    "status": plan.implementation_status,
                }
            )
            return 0

        if args.command in {"run", "agent"}:
            return _run_goal(args.goal, backend=args.backend, shots=args.shots)

        if args.command == "chat":
            print("Shadow313 Quantum Chat — local mode. Type 'exit' to quit.")
            while True:
                try:
                    goal = input("qte> ").strip()
                except (EOFError, KeyboardInterrupt):
                    print()
                    return 0
                if goal.lower() in {"exit", "quit"}:
                    return 0
                if not goal:
                    continue
                try:
                    _run_goal(goal, backend="aer", shots=1024)
                except Exception as exc:
                    print(f"shadow313-quantum: {exc}", file=sys.stderr)

        if args.command == "bind":
            from .binding import TemporalBinder

            payload = json.loads(args.payload_file.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Binding payload must be a JSON object.")
            record = TemporalBinder().create(payload).to_dict()
            rendered = json.dumps(record, indent=2, sort_keys=True)
            if args.output:
                args.output.write_text(rendered + "\\n", encoding="utf-8")
            else:
                print(rendered)
            return 0

        if args.command == "verify":
            from .binding import TemporalBinder

            record = json.loads(args.binding_file.read_text(encoding="utf-8"))
            trusted_key = (
                _load_trusted_public_key(args.trusted_public_key)
                if args.trusted_public_key
                else None
            )
            signature_valid = TemporalBinder.verify(record)
            trusted = (
                TemporalBinder.verify(record, trusted_public_key=trusted_key)
                if trusted_key is not None
                else False
            )
            _print_json(
                {
                    "signature_valid": signature_valid,
                    "trusted_identity_verified": trusted,
                }
            )
            return 0 if signature_valid else 2

        if args.command == "history":
            from .jobs import JobStore

            _print_json({"jobs": JobStore().list_jobs(args.limit)})
            return 0

        parser.error(f"Unsupported command: {args.command}")
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"shadow313-quantum: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
