from __future__ import annotations

"""
shadow313.core.crypto_store  — v4
AES-256-GCM encrypted session store with 4-tier key resolution.

Cipher spec:
  Algorithm:  AES-256-GCM (authenticated encryption)
  Key size:   256 bits (32 bytes)
  Nonce size: 96 bits (12 bytes) — random per operation
  Wire format: nonce(12) || ciphertext+tag (variable)
  Passphrase KDF: Argon2id (time_cost=3, memory_cost=64 MiB, parallelism=4)

Key resolution hierarchy:
  1. OS Keychain (keyring library)
  2. Key file (~/.shadow313/session.key)
  3. Argon2id from passphrase
  4. Auto-generated key (stored in keychain if available)
"""
import json
import logging
import os
import stat
import tempfile
from pathlib import Path
from typing import Optional


_KEY_FILE = Path("~/.shadow313/session.key").expanduser()
_KEYRING_SERVICE = "shadow313"
_KEYRING_USERNAME = "session_key"
logger = logging.getLogger("shadow313.crypto")


class KeyManager:
    """4-tier key resolution for AES-256-GCM session encryption."""

    def __init__(self, key_file: Path = _KEY_FILE) -> None:
        self._key_file = key_file
        self._cached_key: Optional[bytes] = None

    def get_key(self, passphrase: str | None = None) -> bytes:
        if self._cached_key:
            return self._cached_key
        key = self._from_keychain()
        if key:
            self._cached_key = key
            return key
        key = self._from_key_file()
        if key:
            self._cached_key = key
            return key
        if passphrase:
            key = self._from_passphrase(passphrase)
            self._cached_key = key
            return key
        key = os.urandom(32)
        self._store_key(key)
        self._cached_key = key
        return key

    def _from_keychain(self) -> Optional[bytes]:
        try:
            import keyring
        except ImportError:
            return None

        try:
            val = keyring.get_password(_KEYRING_SERVICE, _KEYRING_USERNAME)
        except keyring.errors.KeyringError as exc:
            logger.warning("Keychain lookup unavailable (%s)", type(exc).__name__)
            return None

        if not val:
            return None
        try:
            key = bytes.fromhex(val)
        except ValueError as exc:
            raise RuntimeError("Stored keychain session key is malformed") from exc
        if len(key) != 32:
            raise RuntimeError("Keychain session key has an invalid length")
        return key

    def _from_key_file(self) -> Optional[bytes]:
        parent = self._key_file.parent
        if parent.is_symlink():
            raise RuntimeError("Session key directory must not be a symlink")
        if not parent.exists():
            return None
        if not parent.is_dir():
            raise RuntimeError("Session key parent must be a directory")
        if self._key_file.is_symlink():
            raise RuntimeError("Session key file must not be a symlink")

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(self._key_file, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RuntimeError("Existing session key file cannot be opened safely") from exc

        with os.fdopen(descriptor, "rb") as key_file:
            metadata = os.fstat(key_file.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise RuntimeError("Session key must be a regular file")
            if os.name == "posix":
                if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
                    raise RuntimeError("Session key file must be owned by the current user")
                os.fchmod(key_file.fileno(), 0o600)
            data = key_file.read(33)

        if len(data) != 32:
            raise RuntimeError(
                "Existing session key file has an invalid length; refusing key replacement"
            )
        if os.name == "posix":
            parent.chmod(0o700)
        return data

    def _from_passphrase(self, passphrase: str) -> bytes:
        """Derive a 256-bit key with Argon2id; no weaker KDF fallback is permitted."""
        salt_file = self._key_file.parent / "session.salt"
        if salt_file.exists():
            salt = salt_file.read_bytes()
            if os.name == "posix":
                salt_file.parent.chmod(0o700)
                salt_file.chmod(0o600)
        else:
            salt = os.urandom(32)
            salt_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if os.name == "posix":
                salt_file.parent.chmod(0o700)
            salt_file.write_bytes(salt)
            if os.name == "posix":
                salt_file.chmod(0o600)
        if len(salt) != 32:
            raise RuntimeError("Session passphrase salt is invalid; refusing KDF downgrade")
        try:
            from argon2.low_level import hash_secret_raw, Type
        except ImportError as exc:
            raise RuntimeError(
                "Passphrase-protected sessions require argon2-cffi; "
                "no weaker KDF fallback is allowed"
            ) from exc
        return hash_secret_raw(
            secret=passphrase.encode(),
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=Type.ID,
        )

    def _store_key(self, key: bytes) -> None:
        try:
            import keyring
        except ImportError:
            keyring = None

        if keyring is not None:
            try:
                keyring.set_password(_KEYRING_SERVICE, _KEYRING_USERNAME, key.hex())
                return
            except keyring.errors.KeyringError as exc:
                logger.warning("Keychain store unavailable (%s); using protected key file", type(exc).__name__)

        temporary_path = None
        try:
            parent = self._key_file.parent
            if parent.is_symlink():
                raise RuntimeError("Session key directory must not be a symlink")
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not parent.is_dir() or parent.is_symlink():
                raise RuntimeError("Session key parent must be a real directory")
            if os.name == "posix":
                parent.chmod(0o700)
            if self._key_file.is_symlink():
                raise RuntimeError("Session key file must not be a symlink")

            descriptor, temporary_name = tempfile.mkstemp(
                prefix=".session-key-", dir=parent
            )
            temporary_path = Path(temporary_name)
            if os.name == "posix":
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as key_stream:
                key_stream.write(key)
                key_stream.flush()
                os.fsync(key_stream.fileno())
            os.replace(temporary_path, self._key_file)
            temporary_path = None
            if os.name == "posix":
                self._key_file.chmod(0o600)
        except OSError as exc:
            raise RuntimeError("Unable to persist the session encryption key securely") from exc
        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)

    def rotate_key(self) -> bytes:
        """Generate and store a new key, invalidating the old one."""
        self._cached_key = None
        new_key = os.urandom(32)
        self._store_key(new_key)
        self._cached_key = new_key
        return new_key


class AESGCMCipher:
    """Low-level AES-256-GCM encrypt/decrypt."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key")
        self._key = key

    def encrypt(self, plaintext: str | bytes) -> bytes:
        """Returns nonce(12) || ciphertext+tag."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        nonce = os.urandom(12)
        return nonce + AESGCM(self._key).encrypt(nonce, plaintext, None)

    def decrypt(self, ciphertext: bytes) -> str:
        """Expects nonce(12) || ciphertext+tag. Returns plaintext string."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if len(ciphertext) < 13:
            raise ValueError("Ciphertext too short")
        plaintext = AESGCM(self._key).decrypt(ciphertext[:12], ciphertext[12:], None)
        return plaintext.decode()


class EncryptedSessionStore:
    """Fail-closed AES-256-GCM session storage; never falls back to plaintext."""

    def __init__(
        self,
        session_dir: Path,
        passphrase: str | None = None,
        key_file: Path | None = None,
    ) -> None:
        self._dir = Path(session_dir)
        self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            self._dir.chmod(0o700)
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
        except ImportError as exc:
            raise RuntimeError(
                "Encrypted session storage requires cryptography; "
                "plaintext fallback is disabled"
            ) from exc
        if _AESGCM is None:
            raise RuntimeError("AES-GCM support is unavailable")
        key_manager = KeyManager(key_file or _KEY_FILE)
        self._cipher = AESGCMCipher(key_manager.get_key(passphrase))

    @staticmethod
    def _safe_filename(filename: str) -> str:
        raw_name = str(filename)
        if "\\" in raw_name:
            raise ValueError("Encrypted session filename must not contain Windows path separators")
        candidate = Path(raw_name)
        # Accept exactly one plain filename component. Do not silently basename()
        # a traversal or nested path into a different, apparently-safe filename.
        if (
            candidate.is_absolute()
            or candidate.name != raw_name
            or raw_name in {"", ".", ".."}
            or raw_name.startswith(".")
        ):
            raise ValueError(
                "Encrypted session filename must be a single safe path component"
            )
        return raw_name

    def write_encrypted(self, filename: str, content: str) -> None:
        """Encrypt and atomically persist one session file with owner-only permissions."""
        safe_name = self._safe_filename(filename)
        encrypted = self._cipher.encrypt(content)
        target = self._dir / safe_name
        if target.is_symlink():
            raise ValueError("Encrypted session files must not be symlinks")
        temporary = target.with_name(f".{safe_name}.{os.urandom(8).hex()}.tmp")
        try:
            with open(temporary, "xb") as stream:
                stream.write(encrypted)
            if os.name == "posix":
                temporary.chmod(0o600)
            os.replace(temporary, target)
            if os.name == "posix":
                target.chmod(0o600)
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    def read_encrypted(self, filename: str) -> Optional[str]:
        """Decrypt a session file; authentication failures never fall back to plaintext."""
        safe_name = self._safe_filename(filename)
        target = self._dir / safe_name
        if target.is_symlink():
            raise ValueError("Encrypted session files must not be symlinks")
        if not target.exists():
            return None
        try:
            return self._cipher.decrypt(target.read_bytes())
        except Exception as exc:
            raise ValueError(
                f"Encrypted session file {safe_name!r} failed authentication or decryption"
            ) from exc

    @property
    def is_encrypted(self) -> bool:
        return True


# ── SLHDSASigner — pyspx signatures with an explicit symmetric fallback ──────
import hashlib as _hashlib
import hmac as _hmac


class SLHDSASigner:
    """Legacy signer API backed by SPHINCS+ or a local-only HMAC fallback.

    pyspx exposes SPHINCS+, not the standardized FIPS 205 SLH-DSA interface.
    Receipts name the actual algorithm; HMAC receipts have no public key and
    can only be verified by a holder of the same secret.
    """

    def __init__(self, private_key: bytes | None = None) -> None:
        """Load a pyspx secret key, or generate a new key for the active backend."""
        try:
            import pyspx.shake_128f as backend
        except ImportError:
            backend = None
        self._backend = backend
        if backend is None:
            self._private_key = private_key if private_key is not None else os.urandom(32)
            self._public_key = None
            self.ALGORITHM = "HMAC-SHA3-256"
        else:
            if private_key is None:
                self._public_key, self._private_key = backend.generate_keypair(
                    os.urandom(backend.crypto_sign_SEEDBYTES)
                )
            else:
                if len(private_key) != backend.crypto_sign_SECRETKEYBYTES:
                    raise ValueError(
                        f"SPHINCS+ private key must be "
                        f"{backend.crypto_sign_SECRETKEYBYTES} bytes"
                    )
                self._private_key = private_key
                self._public_key = private_key[-backend.crypto_sign_PUBLICKEYBYTES:]
            self.ALGORITHM = "SPHINCS+-SHAKE-128f"
        self.algorithm_name = self.ALGORITHM

    @property
    def available(self) -> bool:
        """Whether this instance uses public-key signatures rather than HMAC."""
        return self._backend is not None

    @classmethod
    def generate(cls) -> "SLHDSASigner":
        return cls()

    @property
    def public_key(self) -> bytes | None:
        return self._public_key

    def sign(self, message: bytes) -> bytes:
        if self._backend is not None:
            return self._backend.sign(message, self._private_key)
        return _hmac.new(self._private_key, message, _hashlib.sha3_256).digest()

    def verify(self, message: bytes, signature: bytes) -> bool:
        if self._backend is not None:
            if len(signature) != self._backend.crypto_sign_BYTES:
                return False
            return self._backend.verify(message, signature, self._public_key)
        expected = _hmac.new(self._private_key, message, _hashlib.sha3_256).digest()
        return _hmac.compare_digest(signature, expected)

    def sign_receipt(self, receipt_data: dict) -> dict:
        payload = json.dumps(receipt_data, sort_keys=True).encode()
        sig = self.sign(payload)
        return {
            **receipt_data,
            "signature": sig.hex(),
            "algorithm": self.ALGORITHM,
            "public_key": self._public_key.hex() if self._public_key is not None else None,
        }
