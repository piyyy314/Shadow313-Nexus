"""Security and behavior tests for the Shadow313 NEXUS updater."""
from __future__ import annotations

import hashlib
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from shadow313.v4.update.updater import (
    CURRENT_VERSION,
    IntegrityVerifier,
    RollbackManager,
    Updater,
    VersionChecker,
    VersionInfo,
    _is_newer,
)


def _make_wheel(tmp_path: Path, version: str = "4.1.0", name: str = "shadow313-nexus") -> Path:
    wheel = tmp_path / f"shadow313_nexus-{version}-py3-none-any.whl"
    dist_info = f"shadow313_nexus-{version}.dist-info"
    with zipfile.ZipFile(wheel, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(
            f"{dist_info}/METADATA",
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
        )
        archive.writestr(
            f"{dist_info}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: updater-tests\n"
            "Root-Is-Purelib: true\nTag: py3-none-any\n",
        )
        archive.writestr(f"{dist_info}/RECORD", "")
        archive.writestr("shadow313/test-payload.bin", b"x" * 4096)
    return wheel


def _version_info(wheel: Path, sha256: str | None = None) -> VersionInfo:
    return VersionInfo(
        version="4.1.0",
        release_date="2026-12-26T00:00:00Z",
        changelog="test",
        download_url=(
            "https://files.pythonhosted.org/packages/test/"
            "shadow313_nexus-4.1.0-py3-none-any.whl"
        ),
        sha256=sha256 or hashlib.sha256(wheel.read_bytes()).hexdigest(),
        is_newer=True,
        source="pypi",
    )


def test_version_comparison() -> None:
    assert _is_newer("4.1.0")
    assert not _is_newer(CURRENT_VERSION)


def test_integrity_verifier_requires_sha256_and_valid_shadow313_wheel(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path)
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    verifier = IntegrityVerifier()

    assert verifier.verify_sha256(str(wheel), digest)
    assert not verifier.verify_sha256(str(wheel), "")
    assert not verifier.verify_sha256(str(wheel), "0" * 64)

    result = verifier.verify_package(str(wheel), expected_version="4.1.0")
    assert result["valid"] is True
    assert result["name"] == "shadow313-nexus"
    assert result["version"] == "4.1.0"
    assert len(result["sha3_256"]) == 64


def test_integrity_verifier_rejects_wrong_distribution_name(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, name="shadow313")
    result = IntegrityVerifier().verify_package(str(wheel))
    assert result["valid"] is False
    assert "Unexpected distribution name" in result["error"]


def test_rollback_records_are_explicitly_non_restorable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package_dir = tmp_path / "shadow313"
    package_dir.mkdir()
    init_file = package_dir / "__init__.py"
    init_file.write_text("# test package\n", encoding="utf-8")
    monkeypatch.setitem(sys.modules, "shadow313", SimpleNamespace(__file__=str(init_file)))

    manager = RollbackManager(str(tmp_path / "records"))
    record_id = manager.create_backup()
    records = manager.list_backups()

    assert records[0]["backup_id"] == record_id
    assert records[0]["restorable"] is False
    assert manager.rollback(record_id) is False


def test_pypi_checker_uses_canonical_distribution_and_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    digest = "a" * 64
    payload = {
        "info": {"version": "4.1.0", "description": "release notes"},
        "releases": {
            "4.1.0": [
                {
                    "filename": "shadow313_nexus-4.1.0-py3-none-any.whl",
                    "url": (
                        "https://files.pythonhosted.org/packages/test/"
                        "shadow313_nexus-4.1.0-py3-none-any.whl"
                    ),
                    "digests": {"sha256": digest},
                    "upload_time_iso_8601": "2026-12-26T00:00:00Z",
                }
            ]
        },
    }
    response = SimpleNamespace(
        status_code=200,
        json=lambda: payload,
        raise_for_status=lambda: None,
    )
    requested = []
    monkeypatch.setattr(
        "shadow313.v4.update.updater.validate_http_url", lambda url: None
    )
    monkeypatch.setattr(
        "shadow313.v4.update.updater.requests.get",
        lambda url, **kwargs: requested.append(url) or response,
    )

    info = VersionChecker().check_pypi()

    assert requested == ["https://pypi.org/pypi/shadow313-nexus/json"]
    assert info is not None
    assert info.version == "4.1.0"
    assert info.sha256 == digest
    assert info.source == "pypi"


def test_github_release_without_digest_is_not_installable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checker = VersionChecker()
    monkeypatch.setattr(checker, "check_pypi", lambda version="": None)
    monkeypatch.setattr(
        checker,
        "check_github",
        lambda: VersionInfo(
            version="9.9.9",
            release_date="",
            changelog="",
            download_url="https://github.com/example/release.whl",
            sha256="",
            is_newer=True,
            source="github",
        ),
    )

    result = checker.check_all()
    assert result["update_available"] is False
    assert result["unverified_github_release"]["version"] == "9.9.9"


def test_local_update_requires_digest_and_uses_offline_pip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = _make_wheel(tmp_path)
    updater = Updater()
    updater.rollback.create_backup = lambda: "record-test"
    run = Mock(return_value=SimpleNamespace(returncode=0, stderr=""))
    monkeypatch.setattr("shadow313.v4.update.updater.subprocess.run", run)

    missing_digest = updater.update(local_path=str(wheel), version="4.1.0")
    assert missing_digest.success is False
    assert "requires an explicit SHA-256" in missing_digest.message
    run.assert_not_called()

    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    result = updater.update(
        local_path=str(wheel),
        version="4.1.0",
        expected_sha256=digest,
    )

    assert result.success is True
    assert result.method == "local-verified"
    command = run.call_args.args[0]
    assert "--no-index" in command
    assert "--no-deps" in command
    assert str(wheel) in command


def test_github_source_is_rejected_before_pip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    updater = Updater()
    run = Mock()
    monkeypatch.setattr("shadow313.v4.update.updater.subprocess.run", run)

    result = updater.update(version="4.1.0", source="github")

    assert result.success is False
    assert "disabled" in result.message
    run.assert_not_called()


def test_verified_download_accepts_only_matching_wheel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = _make_wheel(tmp_path)
    data = wheel.read_bytes()
    info = _version_info(wheel)

    class FakeResponse:
        status_code = 200
        headers = {"Content-Length": str(len(data))}

        def raise_for_status(self) -> None:
            return None

        def iter_content(self, chunk_size: int):
            yield data[:chunk_size]
            yield data[chunk_size:]

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        "shadow313.v4.update.updater.validate_http_url", lambda url: None
    )
    monkeypatch.setattr(
        "shadow313.v4.update.updater.requests.get",
        lambda *args, **kwargs: FakeResponse(),
    )

    destination = tmp_path / "downloaded.whl"
    result = Updater()._download_verified_wheel(info, str(destination))

    assert result["valid"] is True
    assert destination.read_bytes() == data


def test_remote_update_installs_only_verified_pypi_wheel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = _make_wheel(tmp_path)
    data = wheel.read_bytes()
    info = _version_info(wheel)

    class FakeResponse:
        status_code = 200
        headers = {"Content-Length": str(len(data))}

        def raise_for_status(self) -> None:
            return None

        def iter_content(self, chunk_size: int):
            yield data

        def close(self) -> None:
            return None

    updater = Updater()
    updater.checker.check_pypi = lambda version="": info
    updater.rollback.create_backup = lambda: "record-test"
    run = Mock(return_value=SimpleNamespace(returncode=0, stderr=""))
    monkeypatch.setattr(
        "shadow313.v4.update.updater.validate_http_url", lambda url: None
    )
    monkeypatch.setattr(
        "shadow313.v4.update.updater.requests.get",
        lambda *args, **kwargs: FakeResponse(),
    )
    monkeypatch.setattr("shadow313.v4.update.updater.subprocess.run", run)

    result = updater.update(version="4.1.0", source="pypi")

    assert result.success is True
    assert result.method == "pypi-verified"
    command = run.call_args.args[0]
    assert "--no-index" in command
    assert "--no-deps" in command
    assert str(command[-1]).endswith("shadow313_nexus-4.1.0-py3-none-any.whl")


def test_verified_download_rejects_redirect_and_digest_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = _make_wheel(tmp_path)
    info = _version_info(wheel)

    class RedirectResponse:
        status_code = 302
        headers = {}

        def raise_for_status(self) -> None:
            return None

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        "shadow313.v4.update.updater.validate_http_url", lambda url: None
    )
    monkeypatch.setattr(
        "shadow313.v4.update.updater.requests.get",
        lambda *args, **kwargs: RedirectResponse(),
    )
    with pytest.raises(ValueError, match="redirects are not allowed"):
        Updater()._download_verified_wheel(info, str(tmp_path / "redirect.whl"))

    info.sha256 = "0" * 64

    class ContentResponse:
        status_code = 200
        headers = {}

        def raise_for_status(self) -> None:
            return None

        def iter_content(self, chunk_size: int):
            yield wheel.read_bytes()

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        "shadow313.v4.update.updater.requests.get",
        lambda *args, **kwargs: ContentResponse(),
    )
    with pytest.raises(ValueError, match="SHA-256 does not match"):
        Updater()._download_verified_wheel(info, str(tmp_path / "mismatch.whl"))
    assert not (tmp_path / "mismatch.whl").exists()


def test_dry_run_never_downloads_or_installs(monkeypatch: pytest.MonkeyPatch) -> None:
    updater = Updater()
    run = Mock()
    monkeypatch.setattr("shadow313.v4.update.updater.subprocess.run", run)

    result = updater.update(version="4.1.0", dry_run=True)

    assert result.success is True
    assert result.method == "dry_run"
    assert "no download" in result.message
    run.assert_not_called()
