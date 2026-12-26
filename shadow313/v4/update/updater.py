"""
shadow313.v4.update.updater  — NEXUS Complete
Auto-update system with fail-closed wheel verification.

Features:
  - Version checking against the canonical shadow313-nexus PyPI project
  - HTTPS-only wheel downloads with SHA-256 verification and distribution identity checks
  - No dependency resolution during installation
  - Local offline wheel installation only with an explicit SHA-256 digest
  - GitHub release installation disabled until asset provenance and redirects are verifiable
  - Update metadata records; automatic package restoration is not implemented
  - 313 Temporal Binding receipts when available
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any
import requests

from shadow313.core.safe_http import validate_http_url


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


PYPI_PROJECT = "shadow313-nexus"
PYPI_URL = f"https://pypi.org/pypi/{PYPI_PROJECT}/json"
MAX_PACKAGE_BYTES = 100 * 1024 * 1024
MAX_WHEEL_UNCOMPRESSED_BYTES = 500 * 1024 * 1024
GITHUB_API = "https://api.github.com/repos/piyyy314/Shadow313-Nexus/releases/latest"
CURRENT_VERSION = "4.0.0"


@dataclass
class VersionInfo:
    """Version information from PyPI or GitHub."""

    version: str
    release_date: str
    changelog: str
    download_url: str
    sha256: str
    is_newer: bool
    source: str  # pypi | github | local


@dataclass
class UpdateResult:
    """Result of an update operation."""

    success: bool
    from_version: str
    to_version: str
    method: str
    message: str
    receipt_id: str = ""
    timestamp: str = field(default_factory=_now_iso)


def _version_tuple(v: str) -> tuple:
    """Convert version string to comparable tuple."""
    try:
        return tuple(int(x) for x in v.split(".")[:3])
    except Exception:
        return (0, 0, 0)


def _is_newer(remote: str, current: str = CURRENT_VERSION) -> bool:
    return _version_tuple(remote) > _version_tuple(current)


class VersionChecker:
    """Checks for available updates from PyPI and GitHub."""

    def check_pypi(self, version: str = "") -> VersionInfo | None:
        """Return a PyPI wheel only when its project identity and SHA-256 are available."""
        try:
            if version and not re.fullmatch(r"\d+\.\d+\.\d+(?:[A-Za-z0-9.+-]*)?", version):
                return None
            url = (
                f"https://pypi.org/pypi/{PYPI_PROJECT}/{urllib.parse.quote(version, safe='')}/json"
                if version
                else PYPI_URL
            )
            validate_http_url(url)
            response = requests.get(
                url,
                headers={"User-Agent": "shadow313-nexus/4.0"},
                timeout=10,
                allow_redirects=False,
            )
            if 300 <= response.status_code < 400:
                raise ValueError("PyPI metadata redirects are not allowed")
            response.raise_for_status()
            data = response.json()

            latest = data["info"]["version"]
            release_files = (
                data.get("urls", []) if version else data.get("releases", {}).get(latest, [])
            )
            wheel = next(
                (
                    item
                    for item in release_files
                    if str(item.get("filename", "")).lower().endswith("py3-none-any.whl")
                ),
                None,
            )
            if not wheel:
                return None

            download_url = str(wheel.get("url", ""))
            parsed = urllib.parse.urlsplit(download_url)
            sha256 = str(wheel.get("digests", {}).get("sha256", "")).lower()
            if (
                parsed.scheme != "https"
                or parsed.hostname != "files.pythonhosted.org"
                or parsed.username
                or parsed.password
                or not re.fullmatch(r"[0-9a-f]{64}", sha256)
            ):
                return None

            return VersionInfo(
                version=latest,
                release_date=wheel.get("upload_time_iso_8601") or wheel.get("upload_time", ""),
                changelog=str(data["info"].get("description", ""))[:500],
                download_url=download_url,
                sha256=sha256,
                is_newer=_is_newer(latest),
                source="pypi",
            )
        except Exception as exc:
            logging.getLogger(__name__).debug("PyPI metadata lookup failed: %s", exc)
            return None

    def check_github(self) -> VersionInfo | None:
        """Check GitHub releases for latest version."""
        try:
            validate_http_url(GITHUB_API)
            response = requests.get(
                GITHUB_API,
                headers={
                    "User-Agent": "shadow313/4.0",
                    "Accept": "application/vnd.github.v3+json",
                },
                timeout=10,
                allow_redirects=False,
            )
            if 300 <= response.status_code < 400:
                raise ValueError("GitHub release redirects are not allowed")
            response.raise_for_status()
            data = response.json()

            tag = data.get("tag_name", "").lstrip("v")
            body = data.get("body", "")[:500]
            assets = data.get("assets", [])
            wheel = next((a for a in assets if a["name"].endswith(".whl")), None)

            return VersionInfo(
                version=tag,
                release_date=data.get("published_at", ""),
                changelog=body,
                download_url=wheel["browser_download_url"] if wheel else "",
                sha256="",  # GitHub doesn't provide SHA256 in API
                is_newer=_is_newer(tag),
                source="github",
            )
        except Exception as _exc:  # S01-fixed
            import logging as _log

            _log.getLogger(__name__).debug("suppressed: %s", _exc)
            return None

    def check_all(self) -> dict:
        """Report verified PyPI updates separately from unverified GitHub releases."""
        pypi = self.check_pypi()
        github = self.check_github()
        results: dict[str, Any] = {
            "current_version": CURRENT_VERSION,
            "checked_at": _now_iso(),
            "sources": {},
        }

        if pypi:
            results["sources"]["pypi"] = {
                "version": pypi.version,
                "is_newer": pypi.is_newer,
                "sha256_available": bool(pypi.sha256),
                "source": "pypi",
            }
        else:
            results["verification_unavailable"] = (
                "No verified universal wheel metadata was found for the canonical "
                "shadow313-nexus PyPI project."
            )
        if github:
            results["sources"]["github"] = {
                "version": github.version,
                "is_newer": github.is_newer,
                "sha256_available": bool(github.sha256),
                "source": "github",
            }

        if github and github.is_newer and not github.sha256:
            results["unverified_github_release"] = {
                "version": github.version,
                "reason": "No verified release-asset digest is available.",
            }

        if pypi and pypi.is_newer and pypi.download_url and pypi.sha256:
            results["update_available"] = True
            results["latest_version"] = pypi.version
            results["update_source"] = "pypi"
        else:
            results["update_available"] = False
            results["latest_version"] = pypi.version if pypi else CURRENT_VERSION

        return results


class IntegrityVerifier:
    """Verifies wheel identity, archive integrity, size, and SHA-256 before installation."""

    def verify_sha256(self, file_path: str, expected_sha256: str) -> bool:
        """Fail closed when an expected SHA-256 digest is absent or malformed."""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", str(expected_sha256 or "")):
            return False
        try:
            path = Path(file_path)
            if not path.is_file() or path.stat().st_size > MAX_PACKAGE_BYTES:
                return False
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            return hmac.compare_digest(actual, expected_sha256.lower())
        except Exception:
            return False

    def verify_package(self, package_path: str, expected_version: str = "") -> dict:
        """Validate a Shadow313 NEXUS universal wheel without executing its contents."""
        path = Path(package_path)
        if not path.is_file():
            return {"valid": False, "error": f"Wheel file not found: {package_path}"}
        if path.suffix.lower() != ".whl":
            return {"valid": False, "error": "Only wheel packages are accepted"}

        size = path.stat().st_size
        if size < 1000 or size > MAX_PACKAGE_BYTES:
            return {"valid": False, "error": "Wheel size is outside the permitted bounds"}

        try:
            with zipfile.ZipFile(path) as archive:
                entries = archive.infolist()
                if len(entries) > 5000:
                    return {"valid": False, "error": "Wheel contains too many archive entries"}
                if sum(entry.file_size for entry in entries) > MAX_WHEEL_UNCOMPRESSED_BYTES:
                    return {"valid": False, "error": "Wheel expands beyond the permitted size"}
                for entry in entries:
                    archive_path = PurePosixPath(entry.filename)
                    if (
                        archive_path.is_absolute()
                        or ".." in archive_path.parts
                        or "\\" in entry.filename
                    ):
                        return {"valid": False, "error": "Wheel contains an unsafe archive path"}
                corrupt_entry = archive.testzip()
                if corrupt_entry:
                    return {"valid": False, "error": f"Corrupt wheel entry: {corrupt_entry}"}
                metadata_files = [
                    name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
                ]
                if len(metadata_files) != 1:
                    return {"valid": False, "error": "Wheel must contain exactly one METADATA file"}
                if archive.getinfo(metadata_files[0]).file_size > 1_000_000:
                    return {"valid": False, "error": "Wheel METADATA exceeds the permitted size"}
                metadata = archive.read(metadata_files[0]).decode("utf-8", "replace")
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            return {"valid": False, "error": f"Invalid wheel archive: {exc}"}

        name_match = re.search(r"(?mi)^Name:\s*(.+)$", metadata)
        version_match = re.search(r"(?mi)^Version:\s*(.+)$", metadata)
        package_name = name_match.group(1).strip() if name_match else ""
        package_version = version_match.group(1).strip() if version_match else ""
        canonical_name = re.sub(r"[-_.]+", "-", package_name).lower()
        if canonical_name != PYPI_PROJECT:
            return {
                "valid": False,
                "error": f"Unexpected distribution name: {package_name or 'missing'}",
            }
        if not package_version or (expected_version and package_version != expected_version):
            return {"valid": False, "error": "Wheel version does not match the requested version"}

        data = path.read_bytes()
        return {
            "valid": True,
            "name": package_name,
            "version": package_version,
            "sha256": hashlib.sha256(data).hexdigest(),
            "sha3_256": hashlib.sha3_256(data).hexdigest(),
            "size": size,
            "path": str(path),
        }


class RollbackManager:
    """Records update metadata; automatic restoration is not implemented."""

    def __init__(self, backup_dir: str = "~/.shadow313/update_backups") -> None:
        self._dir = Path(backup_dir).expanduser()
        self._dir.mkdir(parents=True, exist_ok=True)

    def create_backup(self) -> str:
        """Record installation metadata; this is not a restorable file backup."""
        backup_id = f"record_{CURRENT_VERSION}_{int(time.time())}"
        backup_path = self._dir / backup_id
        try:
            import shadow313

            pkg_path = Path(shadow313.__file__).parent
            backup_info = {
                "version": CURRENT_VERSION,
                "pkg_path": str(pkg_path),
                "created_at": _now_iso(),
                "backup_id": backup_id,
                "backup_type": "metadata-only",
                "restorable": False,
            }
            backup_path.mkdir(parents=True, exist_ok=True)
            (backup_path / "backup_info.json").write_text(
                json.dumps(backup_info, indent=2), encoding="utf-8"
            )
            return backup_id
        except Exception as exc:
            logging.getLogger(__name__).warning("Could not record update metadata: %s", exc)
            return f"backup_failed_{type(exc).__name__}"

    def rollback(self, backup_id: str) -> bool:
        """Refuse to claim a rollback when the record contains no package snapshot."""
        backup_path = self._dir / backup_id
        info_file = backup_path / "backup_info.json"
        if not info_file.is_file():
            return False
        try:
            info = json.loads(info_file.read_text(encoding="utf-8"))
            with (self._dir / "rollback.log").open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "ts": _now_iso(),
                            "backup_id": backup_id,
                            "version": info.get("version"),
                            "status": "not_restorable_metadata_only",
                        }
                    )
                    + "\n"
                )
            return False
        except (OSError, ValueError, json.JSONDecodeError):
            return False

    def list_backups(self) -> list[dict]:
        """List metadata records; they are not restorable backups."""
        backups = []
        for directory in self._dir.iterdir():
            if directory.is_dir():
                info_file = directory / "backup_info.json"
                if info_file.is_file():
                    try:
                        backups.append(json.loads(info_file.read_text(encoding="utf-8")))
                    except (OSError, ValueError, json.JSONDecodeError) as exc:
                        logging.getLogger(__name__).debug(
                            "Skipping unreadable update record %s: %s", info_file, exc
                        )
        return sorted(backups, key=lambda item: item.get("created_at", ""), reverse=True)


class Updater:
    """Install only hash-verified Shadow313 NEXUS wheels from the canonical PyPI project."""

    def __init__(self, kernel=None) -> None:
        self._kernel = kernel
        self.checker = VersionChecker()
        self.verifier = IntegrityVerifier()
        self.rollback = RollbackManager()

    def check(self) -> dict:
        """Check for verified PyPI updates and separately report unverified releases."""
        return self.checker.check_all()

    def _download_verified_wheel(self, info: VersionInfo, destination: str) -> dict:
        """Download a bounded wheel from files.pythonhosted.org and verify its digest."""
        parsed = urllib.parse.urlsplit(info.download_url)
        if (
            parsed.scheme != "https"
            or parsed.hostname != "files.pythonhosted.org"
            or parsed.username
            or parsed.password
            or not re.fullmatch(r"[0-9a-fA-F]{64}", info.sha256 or "")
        ):
            raise ValueError("Update artifact URL or SHA-256 is not trusted")
        validate_http_url(info.download_url)

        response = requests.get(
            info.download_url,
            headers={"User-Agent": "shadow313-nexus/4.0"},
            timeout=(5, 30),
            stream=True,
            allow_redirects=False,
        )
        try:
            if 300 <= response.status_code < 400:
                raise ValueError("Update artifact redirects are not allowed")
            response.raise_for_status()
            content_length = response.headers.get("Content-Length", "")
            if content_length:
                try:
                    if int(content_length) > MAX_PACKAGE_BYTES:
                        raise ValueError("Update artifact exceeds the maximum permitted size")
                except ValueError as exc:
                    if "maximum permitted size" in str(exc):
                        raise
            digest = hashlib.sha256()
            total = 0
            with Path(destination).open("wb") as output:
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > MAX_PACKAGE_BYTES:
                        raise ValueError("Update artifact exceeds the maximum permitted size")
                    digest.update(chunk)
                    output.write(chunk)
            if total < 1000:
                raise ValueError("Downloaded wheel is unexpectedly small")
            if not hmac.compare_digest(digest.hexdigest(), info.sha256.lower()):
                raise ValueError("Downloaded wheel SHA-256 does not match PyPI metadata")
            verification = self.verifier.verify_package(destination, expected_version=info.version)
            if not verification.get("valid"):
                raise ValueError(verification.get("error", "Wheel verification failed"))
            return verification
        except Exception:
            Path(destination).unlink(missing_ok=True)
            raise
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()

    def _install_verified_wheel(
        self, wheel_path: str, target_version: str, method: str
    ) -> UpdateResult:
        """Install a previously verified wheel without fetching dependencies."""
        backup_id = self.rollback.create_backup()
        if backup_id.startswith("backup_failed_"):
            return UpdateResult(
                success=False,
                from_version=CURRENT_VERSION,
                to_version=target_version,
                method=method,
                message="Could not record update metadata; installation was not attempted.",
            )
        command = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--quiet",
            "--no-index",
            "--no-deps",
            "--upgrade",
            str(wheel_path),
        ]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=120)
            if result.returncode != 0:
                self.rollback.rollback(backup_id)
                return UpdateResult(
                    success=False,
                    from_version=CURRENT_VERSION,
                    to_version=target_version,
                    method=method,
                    message=(
                        f"Verified wheel installation failed: {result.stderr[:200]}. "
                        "Automatic rollback is not implemented; manually reinstall the "
                        "previous verified wheel."
                    ),
                )

            receipt_id = ""
            if self._kernel:
                try:
                    temporal = self._kernel.get_module("temporal")
                    if temporal:
                        receipt = temporal.engine.bind(
                            {
                                "update": True,
                                "from": CURRENT_VERSION,
                                "to": target_version,
                                "method": method,
                            },
                            session_id="updater",
                            module="update",
                        )
                        receipt_id = receipt.receipt_id
                except Exception as exc:
                    logging.getLogger(__name__).warning(
                        "Update succeeded but temporal receipt creation failed: %s", exc
                    )

            return UpdateResult(
                success=True,
                from_version=CURRENT_VERSION,
                to_version=target_version,
                method=method,
                message=(
                    f"Installed verified {method} wheel for {target_version}; "
                    "dependency resolution was disabled."
                ),
                receipt_id=receipt_id,
            )
        except subprocess.TimeoutExpired:
            self.rollback.rollback(backup_id)
            return UpdateResult(
                success=False,
                from_version=CURRENT_VERSION,
                to_version=target_version,
                method=method,
                message=(
                    "Verified wheel installation timed out. Automatic rollback is not "
                    "implemented; manually reinstall the previous verified wheel."
                ),
            )
        except Exception as exc:
            self.rollback.rollback(backup_id)
            return UpdateResult(
                success=False,
                from_version=CURRENT_VERSION,
                to_version=target_version,
                method=method,
                message=(
                    f"Verified wheel installation error: {exc}. Automatic rollback is not "
                    "implemented; manually reinstall the previous verified wheel."
                ),
            )

    def update(
        self,
        version: str = "",
        source: str = "pypi",
        local_path: str = "",
        dry_run: bool = False,
        expected_sha256: str = "",
    ) -> UpdateResult:
        """Install a wheel only after package identity and SHA-256 verification."""
        target_version = version or CURRENT_VERSION
        if dry_run:
            return UpdateResult(
                success=True,
                from_version=CURRENT_VERSION,
                to_version=target_version,
                method="dry_run",
                message=(
                    f"Dry run only for {target_version}; no download, verification, "
                    "or installation was performed."
                ),
            )

        if local_path:
            if not expected_sha256:
                return UpdateResult(
                    success=False,
                    from_version=CURRENT_VERSION,
                    to_version=target_version,
                    method="local",
                    message="Local wheel installation requires an explicit SHA-256 digest.",
                )
            try:
                wheel_path = Path(local_path).expanduser().resolve(strict=True)
                if not self.verifier.verify_sha256(str(wheel_path), expected_sha256):
                    raise ValueError("Local wheel SHA-256 verification failed")
                verification = self.verifier.verify_package(
                    str(wheel_path), expected_version=version
                )
                if not verification.get("valid"):
                    raise ValueError(verification.get("error", "Local wheel is invalid"))
                return self._install_verified_wheel(
                    str(wheel_path), verification["version"], "local-verified"
                )
            except Exception as exc:
                return UpdateResult(
                    success=False,
                    from_version=CURRENT_VERSION,
                    to_version=target_version,
                    method="local",
                    message=f"Local update rejected: {exc}",
                )

        if source.lower() != "pypi":
            return UpdateResult(
                success=False,
                from_version=CURRENT_VERSION,
                to_version=target_version,
                method=source,
                message=(
                    "GitHub release installation is disabled until a verifiable asset "
                    "digest and a validated redirect chain are available."
                ),
            )

        info = self.checker.check_pypi(version)
        if not info or not info.download_url or not info.sha256:
            return UpdateResult(
                success=False,
                from_version=CURRENT_VERSION,
                to_version=target_version,
                method="pypi",
                message=(
                    "No verified universal wheel is available from the canonical "
                    "shadow313-nexus PyPI project; no installation was attempted."
                ),
            )
        target_version = info.version
        if not info.is_newer:
            if version and target_version != CURRENT_VERSION:
                return UpdateResult(
                    success=False,
                    from_version=CURRENT_VERSION,
                    to_version=target_version,
                    method="pypi",
                    message="Downgrades are disabled.",
                )
            return UpdateResult(
                success=True,
                from_version=CURRENT_VERSION,
                to_version=CURRENT_VERSION,
                method="none",
                message=f"Already at latest verified PyPI version ({CURRENT_VERSION})",
            )

        try:
            filename = Path(urllib.parse.urlsplit(info.download_url).path).name
            if not filename:
                raise ValueError("PyPI metadata did not provide a wheel filename")
            with tempfile.TemporaryDirectory(prefix="shadow313-update-") as temp_dir:
                wheel_path = Path(temp_dir) / filename
                self._download_verified_wheel(info, str(wheel_path))
                return self._install_verified_wheel(
                    str(wheel_path), target_version, "pypi-verified"
                )
        except Exception as exc:
            return UpdateResult(
                success=False,
                from_version=CURRENT_VERSION,
                to_version=target_version,
                method="pypi",
                message=f"Verified update rejected: {exc}",
            )

    def show_changelog(self, version: str = "") -> str:
        """Show changelog for a version."""
        try:
            url = "https://raw.githubusercontent.com/piyyy314/Shadow313-Nexus/main/CHANGELOG.md"
            validate_http_url(url)
            response = requests.get(
                url,
                headers={"User-Agent": "shadow313/4.0"},
                timeout=10,
                allow_redirects=False,
            )
            if 300 <= response.status_code < 400:
                raise ValueError("Changelog redirects are not allowed")
            response.raise_for_status()
            changelog = response.text
            if version:
                # Extract section for specific version
                lines = changelog.splitlines()
                in_section = False
                section_lines = []
                for line in lines:
                    if f"[{version}]" in line or f"## {version}" in line:
                        in_section = True
                    elif in_section and line.startswith("## ["):
                        break
                    if in_section:
                        section_lines.append(line)
                return "\n".join(section_lines) if section_lines else changelog[:2000]
            return changelog[:2000]
        except Exception:
            # Fall back to local CHANGELOG.md
            local = Path("CHANGELOG.md")
            if local.exists():
                return local.read_text()[:2000]
            return "Changelog not available"


class UpdateModule:
    """shadow313.v4.update — Auto-updater. Registered: update"""

    def __init__(self, kernel) -> None:
        self.kernel = kernel
        self.out = kernel.out
        self.updater = Updater(kernel)

    def register(self, kernel) -> None:
        kernel.register("update", self.run)

    def run(
        self,
        check: bool = False,
        install: bool = False,
        version: str = "",
        local: str = "",
        source: str = "pypi",
        sha256: str = "",
        dry_run: bool = False,
        changelog: bool = False,
        rollback: str = "",
        list_backups: bool = False,
    ) -> dict:
        self.out.section("SHADOW313 NEXUS — AUTO-UPDATER")
        result: dict[str, Any] = {}

        if check or (not install and not changelog and not rollback and not list_backups):
            self.out.info(f"Current version: {CURRENT_VERSION}")
            self.out.info("Checking for updates …")
            check_result = self.updater.check()
            result["check"] = check_result

            if check_result.get("update_available"):
                latest = check_result.get("latest_version", "")
                source = check_result.get("update_source", "")
                self.out.warn(f"Update available: {CURRENT_VERSION} → {latest} (via {source})")
                self.out.info("Run: shadow313 update --install to update")
            else:
                if check_result.get("unverified_github_release"):
                    self.out.warn(
                        "A newer GitHub release exists, but this updater cannot validate its "
                        "asset download chain; automatic installation is blocked."
                    )
                elif check_result.get("verification_unavailable"):
                    self.out.warn(check_result["verification_unavailable"])
                else:
                    self.out.success(f"Shadow313 is up to date ({CURRENT_VERSION})")

        if changelog:
            self.out.info("Fetching changelog …")
            cl = self.updater.show_changelog(version)
            print(cl[:2000])
            result["changelog"] = cl[:500]

        if list_backups:
            backups = self.updater.rollback.list_backups()
            if backups:
                rows = [
                    [b.get("backup_id", ""), b.get("version", ""), b.get("created_at", "")[:19]]
                    for b in backups[:10]
                ]
                self.out.table(
                    ["Record ID", "Version", "Created"],
                    rows,
                    "Update Metadata Records (not restorable)",
                )
                self.out.info(
                    "These records do not contain package files and cannot restore an installation."
                )
            else:
                self.out.info("No backups available")
            result["backups"] = backups

        if rollback:
            self.out.warn(
                f"Rollback requested for metadata record {rollback}; no package snapshot exists."
            )
            ok = self.updater.rollback.rollback(rollback)
            if ok:
                self.out.success(f"Rollback to {rollback} completed")
            else:
                self.out.error(
                    "Rollback was not performed: available records are metadata-only; "
                    "automatic restoration is not implemented."
                )
            result["rollback"] = {"success": ok, "backup_id": rollback}

        if install:
            if dry_run:
                self.out.info("Dry run — no download, verification, or installation will occur.")
            else:
                self.out.warn("Updating Shadow313 …")

            update_result = self.updater.update(
                version=version,
                local_path=local,
                source=source,
                expected_sha256=sha256,
                dry_run=dry_run,
            )

            if update_result.success:
                if dry_run:
                    self.out.info(f"Dry run: {update_result.message}")
                else:
                    self.out.success(f"Update: {update_result.message}")
                if update_result.receipt_id:
                    self.out.info(f"313-BIND receipt: {update_result.receipt_id}")
            else:
                self.out.error(f"Update failed: {update_result.message}")

            result["update"] = {
                "success": update_result.success,
                "from_version": update_result.from_version,
                "to_version": update_result.to_version,
                "message": update_result.message,
                "receipt_id": update_result.receipt_id,
            }

        return result
