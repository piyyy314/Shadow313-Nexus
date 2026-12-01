"""313 Temporal Binding with real ML-DSA-65 signatures (NIST FIPS 204).

The ...313 timestamp is an application-level provenance convention, not a
cryptographic security property. SHA3-256 commits to the payload and timestamp;
ML-DSA-65 provides public-key authenticity and integrity.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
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


class MLDSA65Signer:
    """NIST FIPS 204 ML-DSA-65 signer using the pqcrypto implementation."""

    algorithm = "ML-DSA-65"

    def __init__(self, public_key: bytes | None = None, secret_key: bytes | None = None) -> None:
        try:
            from pqcrypto.sign import ml_dsa_65
        except ImportError as exc:
            raise RuntimeError(
                "ML-DSA-65 requires the 'quantum' extra (pqcrypto)."
            ) from exc
        self._module = ml_dsa_65
        if public_key is None and secret_key is None:
            public_key, secret_key = self._module.generate_keypair()
        if public_key is None or secret_key is None:
            raise ValueError("Both ML-DSA public and secret keys are required.")
        self.public_key = bytes(public_key)
        self.secret_key = bytes(secret_key)

    @classmethod
    def load_or_create(cls, key_name: str = "ml-dsa-65-signing-key") -> "MLDSA65Signer":
        """Load a persistent signing key from the OS keychain or create one there."""
        try:
            import keyring
        except ImportError as exc:
            raise RuntimeError(
                "Persistent ML-DSA key custody requires the 'quantum' extra and an OS keychain."
            ) from exc
        service_name = "shadow313-quantum"
        try:
            stored = keyring.get_password(service_name, key_name)
            if stored:
                key_data = json.loads(stored)
                public_key = base64.b64decode(key_data["public_key"], validate=True)
                secret_key = base64.b64decode(key_data["secret_key"], validate=True)
                return cls(public_key=public_key, secret_key=secret_key)
            signer = cls()
            keyring.set_password(
                service_name,
                key_name,
                json.dumps({
                    "public_key": base64.b64encode(signer.public_key).decode("ascii"),
                    "secret_key": base64.b64encode(signer.secret_key).decode("ascii"),
                }),
            )
            return signer
        except Exception as exc:
            raise RuntimeError(
                "OS keychain could not load or persist the ML-DSA signing key; "
                "refusing ephemeral production signing."
            ) from exc

    def sign(self, message: bytes) -> bytes:
        return bytes(self._module.sign(self.secret_key, message))

    def verify(self, message: bytes, signature: bytes, public_key: bytes | None = None) -> bool:
        try:
            self._module.verify(bytes(public_key or self.public_key), message, signature)
            return True
        except Exception:
            return False


class TemporalBinder:
    """Create SHA3-256/ML-DSA-65 signed records with a ...313 timestamp."""

    def __init__(self, signer: MLDSA65Signer | None = None, *, max_wait_seconds: float = 5.0):
        self.signer = signer or MLDSA65Signer.load_or_create()
        self.max_wait_seconds = max_wait_seconds

    def _timestamp(self) -> int:
        deadline = time.monotonic() + self.max_wait_seconds
        while time.monotonic() < deadline:
            timestamp = time.time_ns()
            if timestamp % 1000 == 313:
                return timestamp
        raise BindingError(
            "Unable to obtain a ...313 nanosecond timestamp within the configured budget."
        )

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
        digest = hashlib.sha3_256(
            canonical + b"|" + str(timestamp).encode("ascii")
        ).digest()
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
            digest = hashlib.sha3_256(
                canonical + b"|" + str(timestamp).encode("ascii")
            ).digest()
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
            verifier = MLDSA65Signer(public_key=public_key, secret_key=bytes(0))
            return verifier.verify(digest, signature, public_key)
        except (KeyError, TypeError, ValueError, BindingError):
            return False
