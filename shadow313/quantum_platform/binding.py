"""313 Temporal Binding with real ML-DSA-65 signatures (NIST FIPS 204).

The ...313 timestamp is an application-level provenance convention, not a
cryptographic security property. SHA3-256 commits to the payload and timestamp;
ML-DSA-65 provides public-key authenticity and integrity.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import os
import secrets
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class BindingError(RuntimeError):
    """Raised when a binding cannot be generated or verified."""


@dataclass(frozen=True)
class BindingRecord:
    bind_id: str
    timestamp_ns: int
    payload_hash: str
    signature_algorithm: str
    public_key: str
    signature: str
    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "bind_id": self.bind_id,
            "timestamp_ns": self.timestamp_ns,
            "timestamp_convention": "unix_time_ns_mod_1000_eq_313",
            "payload_hash": self.payload_hash,
            "signature_algorithm": self.signature_algorithm,
            "public_key": self.public_key,
            "signature": self.signature,
            "payload": self.payload,
        }


@contextmanager
def _exclusive_key_file_lock(lock_path: Path):
    """Serialize signer provisioning across processes on POSIX and Windows."""
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if lock_path.is_symlink():
        raise RuntimeError("ML-DSA key lock file must not be a symlink.")
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(lock_path, flags, 0o600)
    handle = os.fdopen(descriptor, "r+b", buffering=0)
    locked = False
    try:
        if os.name == "posix":
            import fcntl

            os.fchmod(handle.fileno(), 0o600)
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            locked = True
        elif os.name == "nt":
            import msvcrt

            lock_function_name = "locking"
            nonblocking_mode_name = "LK_NBLCK"
            lock_region = getattr(msvcrt, lock_function_name)
            lock_nonblocking = getattr(msvcrt, nonblocking_mode_name)
            # Windows byte-range locks can cover the first byte even when
            # the lock file is empty. Do not read/write that byte before
            # acquiring the lock: another process may already own the range.
            deadline = time.monotonic() + 30.0
            while True:
                try:
                    handle.seek(0)
                    lock_region(handle.fileno(), lock_nonblocking, 1)
                    locked = True
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            "Timed out waiting for ML-DSA key provisioning lock."
                        ) from exc
                    time.sleep(0.05)
        else:
            raise RuntimeError("Cross-process ML-DSA key locking is unsupported on this platform.")
        yield
    finally:
        try:
            if locked and os.name == "posix":
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            elif locked and os.name == "nt":
                import msvcrt

                lock_function_name = "locking"
                unlock_mode_name = "LK_UNLCK"
                unlock_region = getattr(msvcrt, lock_function_name)
                unlock_mode = getattr(msvcrt, unlock_mode_name)
                handle.seek(0)
                unlock_region(handle.fileno(), unlock_mode, 1)
        finally:
            handle.close()


class MLDSA65Signer:
    """NIST FIPS 204 ML-DSA-65 signer using the pqcrypto implementation."""

    algorithm = "ML-DSA-65"

    def __init__(self, public_key: bytes | None = None, secret_key: bytes | None = None) -> None:
        try:
            from pqcrypto.sign import ml_dsa_65
        except ImportError as exc:
            raise RuntimeError("ML-DSA-65 requires the 'quantum' extra (pqcrypto).") from exc
        self._module = ml_dsa_65
        if public_key is None and secret_key is None:
            public_key, secret_key = self._module.keygen()
        if public_key is None or secret_key is None:
            raise ValueError("Both ML-DSA public and secret keys are required.")
        self.public_key = bytes(public_key)
        self.secret_key = bytes(secret_key)
        challenge = b"shadow313-ml-dsa-65-key-pair-integrity-check-v2"
        try:
            signature = self._module.sign(self.secret_key, challenge)
            self._module.verify(self.public_key, challenge, signature)
        except Exception as exc:
            raise ValueError("ML-DSA public/private key pair does not match.") from exc

    @classmethod
    def load_or_create(
        cls,
        key_name: str = "ml-dsa-65-wrapping-key",
        key_path: str | Path | None = None,
    ) -> MLDSA65Signer:
        path = Path(key_path or "~/.shadow313/quantum/ml-dsa-65.json").expanduser()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock_path = path.with_name(path.name + ".lock")
        with _exclusive_key_file_lock(lock_path):
            return cls._load_or_create_unlocked(key_name=key_name, key_path=path)

    @staticmethod
    def _require_os_keyring_backend(keyring_module: Any) -> None:
        """Accept only the actual backend class exported by an approved OS module."""
        get_backend = getattr(keyring_module, "get_keyring", None)
        if not callable(get_backend):
            raise RuntimeError("An identifiable OS keyring backend is required.")
        backend = get_backend()
        backend_type = type(backend)
        backend_module = backend_type.__module__
        approved_modules = (
            "keyring.backends.Windows",
            "keyring.backends.macOS",
            "keyring.backends.SecretService",
            "keyring.backends.kwallet",
            "keyring.backends.libsecret",
        )
        if not isinstance(backend_module, str) or not any(
            backend_module == approved or backend_module.startswith(approved + ".")
            for approved in approved_modules
        ):
            raise RuntimeError(
                "Insecure or unrecognized keyring backend; use an approved OS credential store."
            )
        try:
            trusted_module = importlib.import_module(backend_module)
        except ImportError as exc:
            raise RuntimeError("The approved OS keyring module could not be imported.") from exc
        if getattr(trusted_module, backend_type.__name__, None) is not backend_type:
            raise RuntimeError(
                "Keyring backend class identity does not match the approved OS module."
            )

    @classmethod
    def _load_or_create_unlocked(
        cls,
        key_name: str = "ml-dsa-65-wrapping-key",
        key_path: str | Path | None = None,
    ) -> MLDSA65Signer:
        """Load a key only after AEAD, file-mode, metadata and key-pair checks.

        The 32-byte AES wrapping key is held in the OS keychain. The ML-DSA
        private key remains AES-GCM encrypted in a mode-0600 local file.
        """
        try:
            import keyring
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise RuntimeError(
                "Persistent ML-DSA key custody requires keyring and cryptography."
            ) from exc

        service_name = "shadow313-quantum"
        path = Path(key_path or "~/.shadow313/quantum/ml-dsa-65.json").expanduser()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink():
            raise RuntimeError("ML-DSA key file must not be a symlink.")
        if os.name == "posix" and path.parent.stat().st_mode & 0o077:
            raise RuntimeError("ML-DSA key directory must be owner-only (mode 0700).")

        try:
            cls._require_os_keyring_backend(keyring)
            stored_wrap_key = keyring.get_password(service_name, key_name)
            if stored_wrap_key:
                if not path.exists():
                    raise RuntimeError(
                        "Encrypted ML-DSA private-key file is missing while its "
                        "OS keychain wrapping key still exists; refusing to "
                        "generate a replacement signing identity."
                    )
                wrapping_key = base64.b64decode(stored_wrap_key, validate=True)
            else:
                if path.exists():
                    raise RuntimeError(
                        "OS keychain wrapping key is missing; refusing to "
                        "replace the signing key."
                    )
                wrapping_key = secrets.token_bytes(32)
                keyring.set_password(
                    service_name,
                    key_name,
                    base64.b64encode(wrapping_key).decode("ascii"),
                )

            if len(wrapping_key) != 32:
                raise RuntimeError("OS keychain returned an invalid wrapping key.")

            def persist_v2(signer: MLDSA65Signer) -> None:
                nonce = secrets.token_bytes(12)
                aad = (
                    b"shadow313-ml-dsa-65-v2|"
                    + cls.algorithm.encode("ascii")
                    + b"|"
                    + signer.public_key
                )
                ciphertext = AESGCM(wrapping_key).encrypt(
                    nonce,
                    signer.secret_key,
                    aad,
                )
                stored_v2 = {
                    "version": 2,
                    "algorithm": cls.algorithm,
                    "public_key": base64.b64encode(signer.public_key).decode("ascii"),
                    "nonce": base64.b64encode(nonce).decode("ascii"),
                    "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
                }
                temporary_v2 = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
                try:
                    temporary_v2.write_text(
                        json.dumps(stored_v2, sort_keys=True, separators=(",", ":")),
                        encoding="utf-8",
                    )
                    if os.name == "posix":
                        temporary_v2.chmod(0o600)
                    os.replace(temporary_v2, path)
                    if os.name == "posix":
                        path.chmod(0o600)
                finally:
                    if temporary_v2.exists():
                        temporary_v2.unlink()

            if path.exists():
                if os.name == "posix" and path.stat().st_mode & 0o077:
                    raise RuntimeError("ML-DSA key file permissions are broader than mode 0600.")
                stored = json.loads(path.read_text(encoding="utf-8"))
                algorithm = stored.get("algorithm")
                version = stored.get("version", 1)
                if algorithm != cls.algorithm or isinstance(version, bool) or version not in (1, 2):
                    raise RuntimeError("ML-DSA key file metadata is invalid.")
                public_key = base64.b64decode(stored["public_key"], validate=True)
                nonce = base64.b64decode(stored["nonce"], validate=True)
                ciphertext = base64.b64decode(stored["ciphertext"], validate=True)
                aad = (
                    b"shadow313-ml-dsa-65-v1"
                    if version == 1
                    else (
                        b"shadow313-ml-dsa-65-v2|" + algorithm.encode("ascii") + b"|" + public_key
                    )
                )
                secret_key = AESGCM(wrapping_key).decrypt(nonce, ciphertext, aad)
                signer = cls(public_key=public_key, secret_key=secret_key)
                if version == 1:
                    persist_v2(signer)
                return signer

            signer = cls()
            persist_v2(signer)
            return signer
        except Exception as exc:
            raise RuntimeError(
                "OS keychain or encrypted ML-DSA key storage failed; "
                "refusing ephemeral production signing."
            ) from exc

    def sign(self, message: bytes) -> bytes:
        return bytes(self._module.sign(self.secret_key, message))

    def verify(self, message: bytes, signature: bytes, public_key: bytes | None = None) -> bool:
        try:
            self._module.verify(bytes(public_key or self.public_key), message, signature)
            return True
        except (ValueError, TypeError):
            return False


class TemporalBinder:
    """Create SHA3-256/ML-DSA-65 signed records with a ...313 timestamp."""

    def __init__(self, signer: MLDSA65Signer | None = None, *, max_wait_seconds: float = 5.0):
        self.signer = signer or MLDSA65Signer.load_or_create()
        self.max_wait_seconds = max_wait_seconds

    def _timestamp(self) -> int:
        # The ...313 suffix is a serialization convention, not clock precision
        # or trusted-time evidence. Quantize the wall clock to a microsecond,
        # then apply the convention deterministically. This avoids a busy-wait
        # that can never succeed on clocks with 100 ns resolution (for example,
        # Windows FILETIME-backed clocks).
        timestamp_ns = (time.time_ns() // 1_000) * 1_000 + 313
        return timestamp_ns

    @staticmethod
    def _canonical_payload(payload: dict[str, Any]) -> bytes:
        try:
            return json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise BindingError("Binding payload must be finite, JSON-serializable data.") from exc

    def create(self, payload: dict[str, Any]) -> BindingRecord:
        timestamp = self._timestamp()
        canonical = self._canonical_payload(payload)
        digest = hashlib.sha3_256(canonical + b"|" + str(timestamp).encode("ascii")).digest()
        signature = self.signer.sign(digest)
        digest_hex = digest.hex()
        return BindingRecord(
            bind_id=f"313-BIND-{digest_hex[:16]}",
            timestamp_ns=timestamp,
            payload_hash=digest_hex,
            signature_algorithm=self.signer.algorithm,
            public_key=base64.b64encode(self.signer.public_key).decode("ascii"),
            signature=base64.b64encode(signature).decode("ascii"),
            payload=payload,
        )

    @classmethod
    def verify(
        cls,
        record: dict[str, Any],
        *,
        trusted_public_key: bytes | None = None,
    ) -> bool:
        """Verify integrity; optionally require a separately trusted signer key."""
        try:
            if record.get("signature_algorithm") != MLDSA65Signer.algorithm:
                return False
            timestamp = int(record["timestamp_ns"])
            if timestamp % 1000 != 313:
                return False
            payload = record["payload"]
            canonical = cls._canonical_payload(payload)
            digest = hashlib.sha3_256(canonical + b"|" + str(timestamp).encode("ascii")).digest()
            if digest.hex() != record["payload_hash"]:
                return False
            if record.get("bind_id") != f"313-BIND-{digest.hex()[:16]}":
                return False
            public_key = base64.b64decode(record["public_key"], validate=True)
            if trusted_public_key is not None and not secrets.compare_digest(
                public_key, trusted_public_key
            ):
                return False
            signature = base64.b64decode(record["signature"], validate=True)
            from pqcrypto.sign.ml_dsa_65 import verify

            verify(public_key, digest, signature)
            return True
        except (ImportError, KeyError, TypeError, ValueError, BindingError):
            return False
