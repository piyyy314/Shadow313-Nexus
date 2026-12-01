#!/usr/bin/env python3
"""Fail CI when third-party GitHub Actions use mutable references."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ACTION_LINE = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)")
FULL_SHA = re.compile(r"[0-9a-f]{40}")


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


def find_unpinned_actions(root: Path) -> list[str]:
    """Find third-party action references that are not immutable full SHAs."""
    failures: list[str] = []
    for path in action_files(root):
        for line_number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            match = ACTION_LINE.match(line)
            if match is None:
                continue

            reference = match.group(1)
            if reference.startswith(("./", "docker://")):
                continue

            if "@" not in reference or not FULL_SHA.fullmatch(
                reference.rsplit("@", maxsplit=1)[1]
            ):
                failures.append(f"{path}:{line_number}: {reference}")

    return failures


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    failures = find_unpinned_actions(root)
    if failures:
        print("Unpinned GitHub Actions found:")
        print("\n".join(failures))
        return 1

    count = sum(
        1
        for path in action_files(root)
        for line in path.read_text(encoding="utf-8").splitlines()
        if ACTION_LINE.match(line)
    )
    print(f"OK: all {count} third-party action references use full commit SHAs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
