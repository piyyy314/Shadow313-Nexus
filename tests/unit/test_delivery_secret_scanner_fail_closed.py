"""Regression tests for fail-closed delivery secret scanning."""

import builtins
from pathlib import Path

import pytest

from scripts.delivery.daemon_hardened import HardenedDaemon, PreBuildSecretScanner


def test_scanner_import_failure_is_not_treated_as_clean(monkeypatch):
    original_import = builtins.__import__

    def failing_import(name, *args, **kwargs):
        if name == "shadow313.v4.intelligence.secrets_manager":
            raise ImportError("simulated missing scanner dependency")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", failing_import)

    with pytest.raises(RuntimeError, match="scanner is unavailable"):
        PreBuildSecretScanner()


def test_missing_scan_input_fails_closed(tmp_path):
    scanner = PreBuildSecretScanner.__new__(PreBuildSecretScanner)
    scanner._detect = lambda line, context="": []

    with pytest.raises(FileNotFoundError, match="missing or not a regular file"):
        scanner.scan([tmp_path / "missing.html"])


def test_unreadable_scan_input_fails_closed(tmp_path, monkeypatch):
    target = tmp_path / "protected.html"
    target.write_text("ordinary content", encoding="utf-8")
    scanner = PreBuildSecretScanner.__new__(PreBuildSecretScanner)
    scanner._detect = lambda line, context="": []
    original_read_text = Path.read_text

    def failing_read_text(path, *args, **kwargs):
        if path == target:
            raise PermissionError("simulated permission failure")
        return original_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", failing_read_text)

    with pytest.raises(RuntimeError, match="Unable to read secret scan input"):
        scanner.scan([target])


def test_detector_failure_fails_closed(tmp_path):
    target = tmp_path / "ordinary.html"
    target.write_text("ordinary content", encoding="utf-8")
    scanner = PreBuildSecretScanner.__new__(PreBuildSecretScanner)

    def failing_detector(line, context=""):
        raise ValueError("simulated detector failure")

    scanner._detect = failing_detector

    with pytest.raises(RuntimeError, match="Secret detector failed"):
        scanner.scan([target])


def test_delivery_blocks_when_secret_scan_cannot_complete(tmp_path):
    daemon = HardenedDaemon.__new__(HardenedDaemon)
    daemon._scanner = type(
        "FailingScanner",
        (),
        {"scan": lambda self, files: (_ for _ in ()).throw(RuntimeError("scanner offline"))},
    )()
    logged = []
    daemon._log = lambda level, message: logged.append((level, message))

    assert daemon._pre_build_scan([{"name": "index.html"}]) is False
    assert any("Secret scan FAILED" in message for _, message in logged)

def test_secret_scan_does_not_skip_comment_lines(tmp_path):
    target = tmp_path / "commented.html"
    target.write_text("<!-- AWS credential marker -->", encoding="utf-8")
    scanner = PreBuildSecretScanner.__new__(PreBuildSecretScanner)
    scanner._detect = lambda line, context="": (
        ["AWS credential pattern"] if line.startswith("<!--") else []
    )

    findings = scanner.scan([target])

    assert len(findings) == 1
    assert findings[0]["line"] == 1
