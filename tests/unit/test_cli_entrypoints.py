"""CI coverage for the installed Shadow313 console entry points."""

import shutil
import subprocess

import pytest


@pytest.mark.parametrize("command", ["shadow313", "s313-cli"])
def test_installed_console_entrypoint_help_and_version(command: str) -> None:
    executable = shutil.which(command)
    assert executable is not None, f"{command} console script was not installed"

    help_result = subprocess.run(
        [executable, "--help"],
        capture_output=True,
        check=False,
        text=True,
        timeout=15,
    )
    assert help_result.returncode == 0, help_result.stderr
    assert "usage:" in help_result.stdout.lower()

    version_result = subprocess.run(
        [executable, "--version"],
        capture_output=True,
        check=False,
        text=True,
        timeout=15,
    )
    assert version_result.returncode == 0, version_result.stderr
    assert version_result.stdout.strip() == "shadow313 v4.0.0-NEXUS"
