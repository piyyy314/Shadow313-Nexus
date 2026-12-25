"""Local HMAC signing for complete plugin artifacts.

The signature covers every regular file and relative path in the plugin tree,
excluding only the detached signature file itself. This is a local trust
mechanism, not a substitute for Sigstore or an organizational signing service.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SIGNATURE_NAME = "plugin.shadow313sig"
KEY_PATH = Path("~/.shadow313/plugin-artifact-signing.key").expanduser()
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_ARTIFACT_BYTES = 100 * 1024 * 1024


class PluginArtifactSigner:
    """Sign and verify the complete content tree of a plugin directory."""

    def __init__(
        self,
        key_path: Path | None = None,
        key: bytes | str | None = None,
    ) -> None:
        self.key_path = key_path or KEY_PATH
        self._configured_key = key.encode("utf-8") if isinstance(key, str) else key

    def _load_key(self, *, create: bool) -> bytes | None:
        if self._configured_key is not None:
            if not 32 <= len(self._configured_key) <= 4096:
                raise ValueError("Plugin signing key must be between 32 bytes and 4 KiB")
            return self._configured_key
        configured = os.environ.get("SHADOW313_PLUGIN_SIGNING_KEY")
        if configured:
            key = configured.encode("utf-8")
            if not 32 <= len(key) <= 4096:
                raise ValueError("SHADOW313_PLUGIN_SIGNING_KEY must be between 32 bytes and 4 KiB")
            return key

        def read_existing_key() -> bytes:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            descriptor = os.open(self.key_path, flags)
            with os.fdopen(descriptor, "rb") as key_file:
                metadata = os.fstat(key_file.fileno())
                if not stat.S_ISREG(metadata.st_mode):
                    raise ValueError("Plugin signing key must be a regular file")
                if os.name == "posix":
                    if metadata.st_mode & 0o077:
                        raise ValueError("Plugin signing key permissions must be 0600 or stricter")
                    if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
                        raise ValueError("Plugin signing key must be owned by the current user")
                key = key_file.read(4097)
                if len(key) > 4096:
                    raise ValueError("Plugin signing key file exceeds 4 KiB")
                if len(key) < 32:
                    raise ValueError("Plugin signing key file is invalid or too short")
                return key

        parent = self.key_path.parent
        if not parent.exists() and create:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if parent.exists():
            if parent.is_symlink() or not parent.is_dir():
                raise ValueError("Plugin signing key directory must be a real directory")
            if os.name == "posix":
                parent_metadata = parent.stat()
                if parent_metadata.st_mode & 0o077:
                    raise ValueError("Plugin signing key directory permissions must be 0700 or stricter")
                if hasattr(os, "getuid") and parent_metadata.st_uid != os.getuid():
                    raise ValueError("Plugin signing key directory must be owned by the current user")
        if self.key_path.is_symlink():
            raise ValueError("Plugin signing key must not be a symlink")
        if self.key_path.exists():
            return read_existing_key()
        if not create:
            return None
        key = secrets.token_bytes(32)
        try:
            descriptor = os.open(
                self.key_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
        except FileExistsError:
            return read_existing_key()

        with os.fdopen(descriptor, "wb") as key_file:
            key_file.write(key)
            key_file.flush()
            os.fsync(key_file.fileno())
        return key

    @staticmethod
    def _artifact_digest(plugin_dir: Path) -> str:
        requested_root = plugin_dir.expanduser()
        if requested_root.is_symlink():
            raise ValueError("Plugin artifact root must not be a symlink")
        root = requested_root.resolve()
        if not root.is_dir():
            raise ValueError("Plugin artifact must be a real directory")
        if os.name == "posix":
            root_metadata = root.stat()
            if root_metadata.st_mode & 0o022:
                raise ValueError("Plugin artifact root must not be group/world writable")
            if hasattr(os, "getuid") and root_metadata.st_uid != os.getuid():
                raise ValueError("Plugin artifact root must be owned by the current user")

        digest = hashlib.sha256()
        total_bytes = 0
        for item in sorted(root.rglob("*")):
            item_metadata = item.lstat()
            if stat.S_ISLNK(item_metadata.st_mode):
                raise ValueError(f"Plugin artifact contains a symlink: {item.relative_to(root)}")
            if item == root / SIGNATURE_NAME:
                continue
            if stat.S_ISDIR(item_metadata.st_mode):
                if os.name == "posix":
                    if item_metadata.st_mode & 0o022:
                        raise ValueError(f"Plugin directory is group/world writable: {item.relative_to(root)}")
                    if hasattr(os, "getuid") and item_metadata.st_uid != os.getuid():
                        raise ValueError(f"Plugin directory has unexpected owner: {item.relative_to(root)}")
                continue

            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            descriptor = os.open(item, flags)
            with os.fdopen(descriptor, "rb") as artifact_file:
                metadata = os.fstat(artifact_file.fileno())
                if not stat.S_ISREG(metadata.st_mode):
                    raise ValueError(
                        "Plugin artifact contains a non-regular file: "
                        f"{item.relative_to(root)}"
                    )
                if os.name == "posix":
                    if metadata.st_mode & 0o022:
                        raise ValueError(f"Plugin file is group/world writable: {item.relative_to(root)}")
                    if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
                        raise ValueError(f"Plugin file has unexpected owner: {item.relative_to(root)}")
                if metadata.st_size > MAX_FILE_BYTES:
                    raise ValueError(f"Plugin file exceeds 10 MiB: {item.relative_to(root)}")
                total_bytes += metadata.st_size
                if total_bytes > MAX_ARTIFACT_BYTES:
                    raise ValueError("Plugin artifact exceeds 100 MiB")

                content_hash = hashlib.sha256()
                bytes_read = 0
                while chunk := artifact_file.read(64 * 1024):
                    bytes_read += len(chunk)
                    if bytes_read > MAX_FILE_BYTES:
                        raise ValueError(f"Plugin file exceeds 10 MiB: {item.relative_to(root)}")
                    content_hash.update(chunk)
                if bytes_read != metadata.st_size:
                    raise ValueError(f"Plugin file changed while being hashed: {item.relative_to(root)}")

            relative_path = item.relative_to(root).as_posix().encode("utf-8")
            digest.update(len(relative_path).to_bytes(4, "big"))
            digest.update(relative_path)
            digest.update(content_hash.digest())

        return digest.hexdigest()

    def sign(self, plugin_dir: str | Path) -> dict[str, Any]:
        requested_root = Path(plugin_dir).expanduser()
        if requested_root.is_symlink():
            raise ValueError("Plugin artifact root must not be a symlink")
        root = requested_root.resolve()
        key = self._load_key(create=True)
        if key is None:
            raise ValueError("Plugin signing key is unavailable")

        artifact_digest = self._artifact_digest(root)
        message = f"shadow313-plugin-artifact-v1:{artifact_digest}".encode("ascii")
        signature = hmac.new(key, message, hashlib.sha256).hexdigest()
        record = {
            "version": 1,
            "algorithm": "HMAC-SHA256",
            "signer": "shadow313-local",
            "signed_at": datetime.now(UTC).isoformat(),
            "artifact_sha256": artifact_digest,
            "signature": signature,
        }

        destination = root / SIGNATURE_NAME
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=root,
            prefix=".plugin-signature-",
            delete=False,
        ) as temporary:
            temporary.write(json.dumps(record, indent=2) + "\n")
            temporary_path = Path(temporary.name)
        os.replace(temporary_path, destination)
        destination.chmod(0o644)
        return {"valid": True, "plugin": root.name, **record}

    def verify(self, plugin_dir: str | Path) -> dict[str, Any]:
        requested_root = Path(plugin_dir).expanduser()
        if requested_root.is_symlink():
            return {
                "valid": False,
                "reason": "Plugin artifact root must not be a symlink",
            }
        root = requested_root.resolve()
        signature_path = root / SIGNATURE_NAME
        if signature_path.is_symlink():
            return {"valid": False, "reason": "Plugin signature file must not be a symlink"}
        try:
            key = self._load_key(create=False)
            if key is None:
                return {
                    "valid": False,
                    "reason": "Plugin signing trust key is not configured",
                }
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                descriptor = os.open(signature_path, flags)
            except FileNotFoundError:
                return {"valid": False, "reason": "Plugin artifact signature is missing"}
            with os.fdopen(descriptor, "r", encoding="utf-8") as signature_file:
                metadata = os.fstat(signature_file.fileno())
                if not stat.S_ISREG(metadata.st_mode):
                    return {"valid": False, "reason": "Plugin signature must be a regular file"}
                if metadata.st_size > 64 * 1024:
                    return {"valid": False, "reason": "Plugin signature file exceeds 64 KiB"}
                record = json.load(signature_file)
            if not isinstance(record, dict):
                return {
                    "valid": False,
                    "reason": "Plugin signature must contain a JSON object",
                }
            if (
                record.get("version") != 1
                or record.get("algorithm") != "HMAC-SHA256"
                or not isinstance(record.get("signature"), str)
            ):
                return {"valid": False, "reason": "Unsupported plugin signature format"}

            artifact_digest = self._artifact_digest(root)
            if not hmac.compare_digest(
                str(record.get("artifact_sha256", "")),
                artifact_digest,
            ):
                return {
                    "valid": False,
                    "reason": "Plugin artifact content hash mismatch",
                }

            message = f"shadow313-plugin-artifact-v1:{artifact_digest}".encode("ascii")
            expected = hmac.new(key, message, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(record["signature"], expected):
                return {
                    "valid": False,
                    "reason": "Plugin artifact signature is invalid",
                }

            return {
                "valid": True,
                "plugin": root.name,
                "signer": record.get("signer", ""),
                "signed_at": record.get("signed_at", ""),
                "algorithm": record["algorithm"],
                "artifact_sha256": artifact_digest,
            }
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            return {
                "valid": False,
                "reason": f"Plugin signature verification failed: {exc}",
            }


class PluginSignerModule:
    """CLI adapter for signing and verifying canonical plugin artifacts."""

    def __init__(self, kernel: Any) -> None:
        from .manager import PluginRegistry, plugin_require_signed

        config = kernel.config.get("plugins", default={})
        self.kernel = kernel
        self.out = kernel.out
        self.session = kernel.session
        self.signer = PluginArtifactSigner()
        self.registry = PluginRegistry(
            config.get("dir", "~/.shadow313/plugins"),
            require_signed=plugin_require_signed(config),
        )

    def register(self, kernel: Any) -> None:
        kernel.register("plugin_sign", self.run)

    def run(
        self,
        sign: str = "",
        verify: str = "",
        verify_all: bool = False,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if sign:
            ok, message = self.registry.sign(sign)
            result["sign"] = {
                "status": "signed" if ok else "error",
                "message": message,
            }
            self.out.success(message) if ok else self.out.error(message)
        if verify:
            verification = self.registry.verify(verify)
            result["verify"] = verification
            if verification.get("valid"):
                self.out.success("Plugin artifact signature verified.")
            else:
                self.out.error(verification.get("reason", "Plugin artifact signature invalid"))
        if verify_all:
            verifications = self.registry.verify_all()
            result["verify_all"] = verifications
            for verification in verifications:
                if verification.get("valid"):
                    self.out.success(
                        "Verified plugin artifact: " f"{verification.get('plugin', 'unknown')}"
                    )
                else:
                    self.out.error(verification.get("reason", "Plugin artifact signature invalid"))
        self.session.audit("plugin_sign", "run")
        return result
