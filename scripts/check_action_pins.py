#!/usr/bin/env python3
"""Fail CI when third-party GitHub Actions use mutable references."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ACTION_LINE = re.compile(
    r"""^\s*(?:-\s*)?(?:uses|"uses"|'uses')\s*:\s*(.*?)\s*$"""
)
FULL_SHA = re.compile(r"[0-9a-f]{40}")
DOCKER_DIGEST = re.compile(r"docker://[^@\s]+@sha256:[0-9a-f]{64}")


def action_files(root: Path) -> list[Path]:
    """Return workflow, reusable-template, and embedded-workflow sources."""
    paths: set[Path] = set()
    workflow_dir = root / ".github" / "workflows"
    if workflow_dir.is_dir():
        paths.update(workflow_dir.rglob("*.yml"))
        paths.update(workflow_dir.rglob("*.yaml"))

    ci_dir = root / "ci"
    if ci_dir.is_dir():
        paths.update(ci_dir.glob("*.yml.template"))

    embedded_workflow = (
        root / "shadow313" / "v4" / "intelligence" / "secrets_manager.py"
    )
    if embedded_workflow.is_file():
        paths.add(embedded_workflow)

    return sorted(paths)


def extract_action_reference(line: str) -> str | None:
    """Extract a YAML uses value, including quoted keys and quoted values."""
    match = ACTION_LINE.match(line)
    if match is None:
        return None

    value = match.group(1).strip()
    if value.startswith(("'", '"')):
        quote = value[0]
        closing_quote = value.find(quote, 1)
        if closing_quote < 0:
            return value[1:]
        return value[1:closing_quote]

    return value.split("#", maxsplit=1)[0].strip()


def is_immutable_action(reference: str) -> bool:
    """Accept local actions, full Git commit SHAs, or Docker image digests."""
    if reference.startswith("./"):
        return True

    if reference.startswith("docker://"):
        return DOCKER_DIGEST.fullmatch(reference) is not None

    if "@" not in reference:
        return False

    return FULL_SHA.fullmatch(reference.rsplit("@", maxsplit=1)[1]) is not None


def find_unpinned_actions(root: Path) -> list[str]:
    """Find third-party action references that are not immutable."""
    failures: list[str] = []
    for path in action_files(root):
        for line_number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            reference = extract_action_reference(line)
            if reference is not None and not is_immutable_action(reference):
                failures.append(f"{path}:{line_number}: {reference}")

    return failures


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    failures = find_unpinned_actions(root)
    if failures:
        print("Mutable or unpinned GitHub Actions found:")
        print("\n".join(failures))
        return 1

    count = sum(
        1
        for path in action_files(root)
        for line in path.read_text(encoding="utf-8").splitlines()
        if (reference := extract_action_reference(line)) is not None
        and not reference.startswith("./")
    )
    print(f"OK: all {count} third-party action references are immutable.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
