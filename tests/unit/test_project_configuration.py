"""Regression tests for portable project and lint configuration."""

from __future__ import annotations

import tomllib
from pathlib import Path, PurePosixPath, PureWindowsPath

ROOT = Path(__file__).resolve().parents[2]


def test_pyproject_is_valid_toml_and_ruff_ignores_are_portable():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    ignores = config["tool"]["ruff"]["lint"]["per-file-ignores"]

    assert ignores
    assert all(not PureWindowsPath(path).is_absolute() for path in ignores)
    assert all(not PurePosixPath(path).is_absolute() for path in ignores)
    assert all("\\" not in path for path in ignores)


def test_development_extra_includes_coverage_plugin():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dependencies = config["project"]["optional-dependencies"]["dev"]

    assert any(dependency.startswith("pytest-cov") for dependency in dependencies)


def test_requirements_markdown_bound_is_resolvable():
    requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")

    requirement_lines = [line.strip() for line in requirements.splitlines()]

    assert requirement_lines.count("markdown>=3.11.4,<4") == 1
    assert "markdown>=3.11.4" not in requirement_lines
