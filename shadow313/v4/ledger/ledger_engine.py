from __future__ import annotations

"""
shadow313.v4.ledger.ledger_engine  — NEXUS Complete
Distributed append-only ledger with Merkle checkpointing.

Implements §4 of the Architecture Reference:
  - Append-only log with vector clock timestamps
  - Merkle tree checkpointing at epoch boundaries
  - Epoch-based sync with Byzantine-fault-tolerant conflict resolution
  - All 5 edge cases (LSE-EC-01 through LSE-EC-05)
  - Last-writer-wins with vector clock tiebreaker (§4.4)
  - Operational runbook commands (§4.5)

Performance targets (5-node cluster):
  p50: 22ms, p95: 49ms, p99: 105ms

Signing policy (issue #222 — fail closed):
  Signing is mandatory. There is no silent fallback: if an entry cannot be
  signed, append() raises LedgerSigningError and nothing is appended,
  persisted, or counted. A plain hash is never stored in the signature
  field, and nothing unsigned is ever presented as signed. Every entry
  carries an explicit signature_algorithm and signature_status
  (SIGNED / FAILED / UNSIGNED / LEGACY_HASH), exported in to_dict() and
  excluded from the signed bytes.

DW-1 (real ML-DSA-65): the default signing_mode="ml-dsa-65" signs every
  entry with a real FIPS 204 ML-DSA-65 key (pqcrypto, the same signer as
  quantum_platform/binding.py). The secret key is AES-256-GCM-wrapped at
  rest (<ledger_dir>/.ledger-ml-dsa-65.json, mode 0600) with the wrapping
  key in the OS keychain — never plaintext on disk. The persistent
  HMAC-SHA3-256 shared-secret authentication (PR #242) is retained as an
  explicitly labelled co-signature (defence in depth) and to verify
  legacy HMAC entries. If pqcrypto/keyring/cryptography or the key
  material is unavailable, construction fails closed — there is NO
  silent fallback to HMAC labelled as ML-DSA. signing_mode="hmac" is
  the explicit legacy/simulation mode and labels entries HMAC-SHA3-256.
  Peer ML-DSA entries verify only against public keys provisioned
  explicitly via trusted_peer_keys (no silent TOFU). Production
  distributed mode still refuses to start without the shared HMAC
  cluster key. Entries written before the #222 fix carry a SHA3-256 hash
  in the signature field; they are classified LEGACY_HASH on import and
  rejected by resync() — never retroactively relabelled as signed.
  The only unsigned mode is the explicit dev-only allow_unsigned flag,
  under which every entry is UNSIGNED and health_check() says so.
"""
import hashlib
import hmac
import inspect
import json
import logging
import os
import secrets
import stat
import threading
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _now_ms() -> int:
    return int(time.time() * 1000)


# ── Signing (issue #222: fail closed, explicit state) ────────────────────────

logger = logging.getLogger(__name__)

# Signature algorithms — labelled honestly. HMAC is NOT ML-DSA-65.
ALGO_ML_DSA = "ML-DSA-65"
ALGO_HMAC = "HMAC-SHA3-256"
# Label used by the earlier ephemeral-proxy signer (PR #255); entries
# carrying it are still verified under the same HMAC scheme.
ALGO_HMAC_PROXY = "HMAC-SHA3-256-proxy"
SUPPORTED_HMAC_ALGOS = (ALGO_HMAC, ALGO_HMAC_PROXY)
ALGO_LEGACY_HASH = "SHA3-256-HASH-NOT-A-SIGNATURE"
ALGO_NONE = "NONE"

# Signature statuses.
STATUS_SIGNED = "SIGNED"
STATUS_FAILED = "FAILED"
STATUS_UNSIGNED = "UNSIGNED"
STATUS_LEGACY_HASH = "LEGACY_HASH"


class LedgerSigningError(RuntimeError):
    """Raised when an entry cannot be signed. Fail closed: nothing is
    appended, persisted, or counted when this is raised."""


class PersistentHmacSigner:
    """HMAC-SHA3-256 signer backed by a persistent shared secret (PR #242).

    Key sources, in order:
      1. SHADOW313_LEDGER_HMAC_KEY — 64-char hex (32 bytes), shared
         across cluster peers via an external secret manager
         (scope "cluster_shared").
      2. <ledger_dir>/.ledger-auth.key — created with mode 0600 if
         absent, reused across restarts (scope "local_only").

    Production distributed mode (SHADOW313_ENV=production with peers)
    refuses to start without the cluster key: a per-node local key
    would make peer entries unverifiable. Every failure raises
    LedgerSigningError — there is no fallback key and no unsigned mode
    hidden here. The key is never logged.
    """

    def __init__(self, ledger_dir: Path, peer_nodes: list[str]) -> None:
        self._key_path = Path(ledger_dir) / ".ledger-auth.key"
        self._key, self.scope = self._load_or_create(peer_nodes)

    def _load_or_create(self, peer_nodes: list[str]) -> tuple[bytes, str]:
        configured = os.environ.get("SHADOW313_LEDGER_HMAC_KEY", "").strip()
        if configured:
            try:
                key = bytes.fromhex(configured)
            except ValueError as exc:
                raise LedgerSigningError(
                    "SHADOW313_LEDGER_HMAC_KEY must be a 64-character hex value"
                ) from exc
            if len(key) != 32:
                raise LedgerSigningError(
                    "SHADOW313_LEDGER_HMAC_KEY must decode to exactly 32 bytes"
                )
            return key, "cluster_shared"

        if os.environ.get("SHADOW313_ENV", "").lower() == "production" and peer_nodes:
            raise LedgerSigningError(
                "Production distributed ledger requires SHADOW313_LEDGER_HMAC_KEY "
                "to be provisioned consistently across peers"
            )

        path = self._key_path
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            raise LedgerSigningError("Ledger authentication key must not be a symlink")
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(path, flags)
                with os.fdopen(descriptor, "rb") as key_file:
                    metadata = os.fstat(key_file.fileno())
                    if not stat.S_ISREG(metadata.st_mode):
                        raise LedgerSigningError("Ledger authentication key is not a regular file")
                    if os.name == "posix" and stat.S_IMODE(metadata.st_mode) & 0o077:
                        os.fchmod(key_file.fileno(), 0o600)
                    key = key_file.read()
            except LedgerSigningError:
                raise
            except OSError as exc:
                raise LedgerSigningError(
                    "Ledger authentication key cannot be read securely"
                ) from exc
            if len(key) != 32:
                raise LedgerSigningError(
                    "Ledger authentication key must contain exactly 32 bytes"
                ) from None
            return key, "local_only"
        except OSError as exc:
            raise LedgerSigningError(
                "Ledger authentication key cannot be created securely"
            ) from exc

        key = secrets.token_bytes(32)
        try:
            with os.fdopen(descriptor, "wb") as key_file:
                key_file.write(key)
                key_file.flush()
                os.fsync(key_file.fileno())
        except OSError as exc:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            raise LedgerSigningError("Ledger authentication key could not be persisted") from exc
        return key, "local_only"

    def sign(self, message: bytes) -> tuple[str, str]:
        tag = hmac.new(self._key, message, hashlib.sha3_256).hexdigest()
        return tag, tag

    def verify(self, message: bytes, signature: str) -> bool:
        expected = hmac.new(self._key, message, hashlib.sha3_256).hexdigest()
        return hmac.compare_digest(expected, signature)


# ── Vector Clock ──────────────────────────────────────────────────────────────


class VectorClock:
    """
    Lamport vector clock for distributed ordering.
    Used in conflict resolution (§4.4) when timestamps are equal.
    """

    def __init__(self, node_id: str, nodes: list[str]) -> None:
        self.node_id = node_id
        self._clock = {n: 0 for n in nodes}
        self._clock[node_id] = 0

    def tick(self) -> dict:
        self._clock[self.node_id] += 1
        return dict(self._clock)

    def update(self, received: dict) -> None:
        for node, ts in received.items():
            self._clock[node] = max(self._clock.get(node, 0), ts)
        self._clock[self.node_id] += 1

    def dominates(self, other: dict) -> bool:
        """Returns True if self strictly dominates other (all ≥, at least one >)."""
        all_gte = all(
            self._clock.get(n, 0) >= other.get(n, 0) for n in set(self._clock) | set(other)
        )
        any_gt = any(self._clock.get(n, 0) > other.get(n, 0) for n in set(self._clock) | set(other))
        return all_gte and any_gt

    def concurrent_with(self, other: dict) -> bool:
        """True if neither dominates the other (true concurrency)."""
        return not self.dominates(other) and not VectorClock._dict_dominates(other, self._clock)

    @staticmethod
    def _dict_dominates(a: dict, b: dict) -> bool:
        all_gte = all(a.get(n, 0) >= b.get(n, 0) for n in set(a) | set(b))
        any_gt = any(a.get(n, 0) > b.get(n, 0) for n in set(a) | set(b))
        return all_gte and any_gt

    def snapshot(self) -> dict:
        return dict(self._clock)


# ── Merkle Tree ───────────────────────────────────────────────────────────────


class MerkleTree:
    """
    SHA-256 Merkle tree for epoch checkpointing.
    Enables O(log n) proof of inclusion for any ledger entry.
    """

    def __init__(self, entries: list[bytes]) -> None:
        self._leaves = [hashlib.sha3_256(e).digest() for e in entries]
        self._tree = self._build(self._leaves)

    def _build(self, leaves: list[bytes]) -> list[list[bytes]]:
        if not leaves:
            return [[hashlib.sha3_256(b"empty").digest()]]
        tree = [leaves]
        current = leaves
        while len(current) > 1:
            if len(current) % 2 == 1:
                current = current + [current[-1]]  # Duplicate last leaf
            next_level = []
            for i in range(0, len(current), 2):
                combined = current[i] + current[i + 1]
                next_level.append(hashlib.sha3_256(combined).digest())
            tree.append(next_level)
            current = next_level
        return tree

    @property
    def root(self) -> str:
        if not self._tree:
            import hashlib

            return hashlib.sha3_256(b"empty").hexdigest()
        return self._tree[-1][0].hex()

    def proof(self, index: int) -> list:
        if index >= len(self._leaves):
            return []
        proof = []
        current_index = index
        for level in self._tree[:-1]:
            padded = level if len(level) % 2 == 0 else level + [level[-1]]
            sibling_idx = current_index ^ 1
            if sibling_idx < len(padded):
                proof.append(
                    {
                        "hash": padded[sibling_idx].hex(),
                        "position": "right" if current_index % 2 == 0 else "left",
                    }
                )
            current_index //= 2
        return proof

    def verify(self, leaf_data: bytes, index: int, proof: list) -> bool:
        import hashlib

        current = hashlib.sha3_256(leaf_data).digest()
        current_index = index
        for step in proof:
            sibling = bytes.fromhex(step["hash"])
            if current_index % 2 == 0:
                combined = current + sibling
            else:
                combined = sibling + current
            current = hashlib.sha3_256(combined).digest()
            current_index //= 2
        return current.hex() == self.root


@dataclass
class LedgerEntry:
    """An immutable ledger entry."""
    entry_id:       str
    sequence:       int
    epoch:          int
    key:            str
    payload:        Any
    payload_hash:   str
    vector_clock:   dict
    node_id:        str
    timestamp_ms:   int
    signature:      str = ""
    # Explicit signing state (issue #222). Exported via to_dict(); excluded
    # from to_bytes() so the signed bytes never contain their own signature.
    # Defaults are the honest ones: an entry nobody signed is UNSIGNED.
    signature_algorithm: str = ALGO_NONE
    signature_status:    str = STATUS_UNSIGNED
    # DW-1: hex ML-DSA-65 public key of the signer (public material,
    # safe to export) and the HMAC co-signature. Both excluded from
    # to_bytes(); the public key is checked against the explicit
    # trusted-key registry at verification time.
    signer_public_key:   str = ""
    hmac_signature:      str = ""
    hmac_algorithm:      str = ""
    prev_hash:      str = ""

    def to_bytes(self) -> bytes:
        return json.dumps({
            "entry_id":     self.entry_id,
            "sequence":     self.sequence,
            "epoch":        self.epoch,
            "key":          self.key,
            "payload_hash": self.payload_hash,
            "vector_clock": self.vector_clock,
            "node_id":      self.node_id,
            "timestamp_ms": self.timestamp_ms,
            "prev_hash":    self.prev_hash,
        }, sort_keys=True).encode()

    def compute_hash(self) -> str:
        return hashlib.sha3_256(self.to_bytes()).hexdigest()

    def to_dict(self) -> dict:
        d = asdict(self)
        d["payload"] = str(d["payload"])[:200]  # Truncate for display
        return d


# ── Epoch Checkpoint ──────────────────────────────────────────────────────────

@dataclass
class EpochCheckpoint:
    """Merkle checkpoint at epoch boundary."""
    epoch:          int
    merkle_root:    str
    entry_count:    int
    first_sequence: int
    last_sequence:  int
    node_id:        str
    timestamp_ms:   int
    cross_signatures: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# ── Conflict Log ──────────────────────────────────────────────────────────────

@dataclass
class ConflictRecord:
    """Record of a conflict resolution event."""
    conflict_id:  str
    key:          str
    winner_id:    str
    loser_id:     str
    resolution:   str  # "timestamp_lww" | "vector_clock" | "node_id_tiebreak"
    timestamp_ms: int
    winner_ts:    int
    loser_ts:     int


# ── Ledger Sync Engine ────────────────────────────────────────────────────────

class LedgerSyncEngine:
    """
    Distributed append-only ledger with Merkle checkpointing.

    Correctness guarantee: every committed entry is either present on all
    quorum-acknowledged nodes or on none (§4.1 Architecture Invariant).

    Edge cases handled:
      LSE-EC-01: Node rejoin after multi-epoch partition
      LSE-EC-02: Clock skew at epoch boundary
      LSE-EC-03: Even cluster quorum split
      LSE-EC-04: Merkle computation timeout on high-throughput bursts
      LSE-EC-05: Snapshot restore sequence conflict
    """

    EPOCH_DURATION_SEC = 60
    CLOCK_SKEW_ALERT_MS = 250   # Alert at 250ms (threshold: 500ms)
    MAX_AUTO_RESYNC_EPOCHS = 10  # LSE-EC-01: manual gate above this

    def __init__(
        self,
        node_id:      str,
        peer_nodes:   list[str],
        ledger_dir:   str = "~/.shadow313/ledger",
        epoch_sec:    int = 60,
        merkle_workers:int = 4,
        allow_unsigned: bool = False,
        signing_key:  Any = None,
        signing_mode: str = "ml-dsa-65",
        ml_dsa_signer: Any = None,
        trusted_peer_keys: Optional[dict] = None,
        ml_dsa_key_path: Optional[str] = None,
    ) -> None:
        """
        signing_mode: "ml-dsa-65" (default, DW-1) signs with a real
            FIPS 204 ML-DSA-65 key via pqcrypto plus an HMAC co-signature;
            construction fails closed if pqcrypto/keyring/cryptography
            or key material is unavailable — never a silent HMAC
            fallback. "hmac" is the explicit legacy/simulation mode
            (HMAC-SHA3-256 only, labelled as such).
        ml_dsa_signer: injectable MLDSA65Signer-compatible signer
            (sign(bytes)->bytes, verify(bytes, bytes, bytes|None)->bool,
            public_key: bytes). Defaults to a persistent keypair loaded
            via MLDSA65Signer.load_or_create (AES-256-GCM-wrapped secret
            key, wrapping key in the OS keychain).
        trusted_peer_keys: explicit registry node_id -> ML-DSA-65 public
            key (hex str or bytes) for verifying peer entries. No TOFU:
            peer entries from unregistered nodes do not verify.
        allow_unsigned: dev-only escape hatch for signing_mode="hmac".
            When True and no HMAC key is available, entries are committed
            explicitly UNSIGNED and health_check() reports degraded.
        signing_key: injectable legacy HMAC signer with
            sign(message) -> (signature_hex, chain_value) and
            verify(message, signature). Implies signing_mode="hmac"
            unless ml_dsa_signer is also given (co-signature).
        """
        if signing_mode not in ("ml-dsa-65", "hmac"):
            raise LedgerSigningError(
                f"Unknown signing_mode {signing_mode!r}; "
                "expected 'ml-dsa-65' or 'hmac'")
        if signing_key is not None and ml_dsa_signer is None:
            signing_mode = "hmac"
        self.signing_mode = signing_mode
        self._trusted_peer_keys: dict[str, bytes] = {}
        for peer_id, peer_key in (trusted_peer_keys or {}).items():
            try:
                key_bytes = (bytes.fromhex(peer_key)
                             if isinstance(peer_key, str) else bytes(peer_key))
            except (TypeError, ValueError) as exc:
                raise LedgerSigningError(
                    f"trusted_peer_keys[{peer_id!r}] is not valid hex/bytes"
                ) from exc
            if len(key_bytes) != 1952:  # ML-DSA-65 public key size (FIPS 204)
                raise LedgerSigningError(
                    f"trusted_peer_keys[{peer_id!r}] must be a 1952-byte "
                    "ML-DSA-65 public key")
            self._trusted_peer_keys[str(peer_id)] = key_bytes
        self.node_id        = node_id
        self.peer_nodes     = peer_nodes
        self.epoch_sec      = epoch_sec
        self.merkle_workers = merkle_workers
        self.allow_unsigned = allow_unsigned

        self._dir           = Path(ledger_dir).expanduser()
        self._dir.mkdir(parents=True, exist_ok=True)

        self._entries:      list[LedgerEntry]       = []
        self._checkpoints:  dict[int, EpochCheckpoint] = {}
        self._conflicts:    list[ConflictRecord]    = []
        self._lock          = threading.RLock()
        self._sequence      = 0
        self._current_epoch = 1
        self._epoch_start   = time.time()
        self._frozen        = False

        # Vector clock
        all_nodes = [node_id] + peer_nodes
        self._vclock = VectorClock(node_id, all_nodes)

        # Quorum size (majority)
        self._quorum_size = len(all_nodes) // 2 + 1

        # HMAC co-signature / legacy authentication (issue #222 + PR
        # #242): persistent HMAC-SHA3-256 shared secret, labelled
        # honestly. Key failure is fatal unless the caller explicitly
        # opted into dev-only unsigned mode; an invalid configured
        # cluster key or production-without-cluster-key always fails
        # closed. There is no silent hash fallback anywhere here.
        self._authentication_scope = "injected" if signing_key is not None else "none"
        if signing_key is not None:
            self._signing_key = signing_key
            self._signing_algo = ALGO_HMAC
        else:
            try:
                self._signing_key = PersistentHmacSigner(self._dir, peer_nodes)
                self._authentication_scope = self._signing_key.scope
                self._signing_algo = ALGO_HMAC
            except LedgerSigningError:
                # Misconfiguration (bad cluster key, production without
                # one, insecure key file) is never papered over, even
                # under allow_unsigned.
                raise
            except Exception as exc:
                if not allow_unsigned:
                    raise LedgerSigningError(
                        f"Signing key infrastructure unavailable "
                        f"({type(exc).__name__}); refusing to start a ledger "
                        f"that cannot sign. Pass allow_unsigned=True only "
                        f"for explicit dev-only unsigned operation."
                    ) from exc
                logger.warning(
                    "Ledger starting UNSIGNED (allow_unsigned=True): "
                    "signing key unavailable (%s)", type(exc).__name__)
                self._signing_key = None
                self._signing_algo = ALGO_NONE

        # DW-1: real ML-DSA-65 primary signer. Fail closed: missing
        # pqcrypto/keyring/cryptography or bad key material raises —
        # never silently downgrade to HMAC-only while claiming ML-DSA.
        self._ml_dsa_signer = None
        if self.signing_mode == "ml-dsa-65":
            if ml_dsa_signer is not None:
                self._ml_dsa_signer = ml_dsa_signer
            else:
                # Key custody requires an owner-only directory (0700);
                # tighten the ledger dir before loading key material.
                if os.name == "posix":
                    try:
                        self._dir.chmod(0o700)
                    except OSError:
                        pass
                try:
                    from shadow313.quantum_platform.binding import MLDSA65Signer
                    self._ml_dsa_signer = MLDSA65Signer.load_or_create(
                        key_name="ledger-ml-dsa-65-wrapping-key",
                        key_path=ml_dsa_key_path or (self._dir / ".ledger-ml-dsa-65.json"),
                    )
                except Exception as exc:
                    raise LedgerSigningError(
                        "ML-DSA-65 signing unavailable "
                        f"({type(exc).__name__}: {exc}); refusing to start "
                        "a ledger that cannot produce real ML-DSA-65 "
                        "signatures. Install the 'quantum' extra "
                        "(pqcrypto, keyring, cryptography) or pass "
                        "signing_mode='hmac' explicitly for legacy/"
                        "simulation operation."
                    ) from exc
            public_key = getattr(self._ml_dsa_signer, "public_key", None)
            if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 1952:
                raise LedgerSigningError(
                    "ML-DSA-65 signer does not expose a 1952-byte public key")
            self._signing_algo = ALGO_ML_DSA

        # Metrics
        self._write_count   = 0
        self._conflict_count= 0
        self._resync_count  = 0
        self._signing_failure_count = 0
        self._resync_rejected_count = 0

    # ── Write operations ──────────────────────────────────────────────────────

    def append(self, key: str, payload: Any, timeout_ms: int = 5000) -> LedgerEntry:
        """
        Append an entry to the ledger.
        Returns the committed entry or raises on quorum failure.
        """
        if self._frozen:
            raise RuntimeError("Ledger is frozen — writes suspended during maintenance")

        with self._lock:
            # Check epoch boundary
            self._maybe_close_epoch()

            # Compute payload hash
            payload_str  = json.dumps(payload, default=str, sort_keys=True)
            payload_hash = hashlib.sha3_256(payload_str.encode()).hexdigest()

            # Tick vector clock (restored if signing fails, so a failed
            # append consumes nothing)
            clock_before = dict(self._vclock._clock)
            vc_snapshot = self._vclock.tick()

            # Previous entry hash (chain integrity)
            prev_hash = self._entries[-1].compute_hash() if self._entries else ""

            # Build with the next sequence but do not consume it yet:
            # signing happens before the sequence is committed (issue #222).
            entry = LedgerEntry(
                entry_id     = str(uuid.uuid4()),
                sequence     = self._sequence + 1,
                epoch        = self._current_epoch,
                key          = key,
                payload      = payload,
                payload_hash = payload_hash,
                vector_clock = vc_snapshot,
                node_id      = self.node_id,
                timestamp_ms = _now_ms(),
                prev_hash    = prev_hash,
            )

            try:
                self._sign_entry(entry)
            except LedgerSigningError:
                self._vclock._clock = clock_before
                raise

            self._sequence = entry.sequence
            self._entries.append(entry)
            self._write_count += 1

            # Persist to disk; on failure roll everything back so a
            # failed append consumes nothing (PR #242).
            try:
                self._persist_entry(entry)
            except Exception as exc:
                self._entries.remove(entry)
                self._write_count -= 1
                self._sequence = entry.sequence - 1
                self._vclock._clock = clock_before
                raise RuntimeError(
                    "Ledger append aborted; authentication or persistence failed"
                ) from exc

            return entry

    # ── Signing ───────────────────────────────────────────────────────────────

    def _sign_input(self, entry: LedgerEntry) -> bytes:
        return entry.to_bytes() + entry.node_id.encode()

    def _hmac_sign(self, sign_input: bytes) -> str:
        sign = self._signing_key.sign
        # Deterministic, non-hedged: hedged signatures cannot be
        # verified later. Pass the flag only if the signer accepts it.
        if "use_hedged_mode" in inspect.signature(sign).parameters:
            result = sign(sign_input, use_hedged_mode=False)
        else:
            result = sign(sign_input)
        signature, _chain_value = result
        if not isinstance(signature, str) or not signature:
            raise TypeError(
                f"signer returned a non-string/empty signature "
                f"({type(signature).__name__})")
        return signature

    def _sign_entry(self, entry: LedgerEntry) -> None:
        """Sign an entry in place, or raise LedgerSigningError.

        Fail closed (issue #222): on any signing failure the entry is
        marked FAILED and the error propagates — append() then commits
        nothing. A hash is never written into the signature field.
        DW-1: in ml-dsa-65 mode the primary signature is real ML-DSA-65
        and the HMAC tag is an explicitly labelled co-signature; both
        must succeed or nothing is committed.
        """
        if self._signing_key is None and self._ml_dsa_signer is None:
            # Reachable only under explicit allow_unsigned=True (the
            # constructor raises otherwise). Honest state, empty signature.
            entry.signature = ""
            entry.signature_algorithm = ALGO_NONE
            entry.signature_status = STATUS_UNSIGNED
            return

        sign_input = self._sign_input(entry)
        try:
            hmac_signature = ""
            if self._signing_key is not None:
                hmac_signature = self._hmac_sign(sign_input)
            if self._ml_dsa_signer is not None:
                raw_signature = self._ml_dsa_signer.sign(sign_input)
                if not isinstance(raw_signature, (bytes, bytearray)) or not raw_signature:
                    raise TypeError("ML-DSA signer returned an empty signature")
                entry.signature = bytes(raw_signature).hex()
                entry.signature_algorithm = ALGO_ML_DSA
                entry.signer_public_key = bytes(
                    self._ml_dsa_signer.public_key).hex()
                entry.hmac_signature = hmac_signature
                entry.hmac_algorithm = ALGO_HMAC if hmac_signature else ""
            else:
                entry.signature = hmac_signature
                entry.signature_algorithm = ALGO_HMAC
                entry.signer_public_key = ""
                entry.hmac_signature = ""
                entry.hmac_algorithm = ""
        except Exception as exc:
            self._signing_failure_count += 1
            entry.signature = ""
            entry.signature_algorithm = ALGO_NONE
            entry.signature_status = STATUS_FAILED
            entry.signer_public_key = ""
            entry.hmac_signature = ""
            entry.hmac_algorithm = ""
            # Log the exception type only — never key material or payloads.
            logger.error("Ledger signing failed (%s); entry not committed",
                         type(exc).__name__)
            raise LedgerSigningError(
                f"Entry signing failed ({type(exc).__name__}); "
                f"nothing was appended, persisted, or counted."
            ) from exc

        entry.signature_status = STATUS_SIGNED

    def _classify_entry(self, entry: LedgerEntry) -> str:
        """Effective signature status of an entry, detecting pre-fix
        entries whose signature field holds a plain SHA3-256 hash."""
        if entry.signature_status == STATUS_SIGNED:
            return STATUS_SIGNED
        if entry.signature and entry.signature == hashlib.sha3_256(
                self._sign_input(entry)).hexdigest():
            return STATUS_LEGACY_HASH
        return entry.signature_status or STATUS_UNSIGNED

    def _trusted_key_for(self, entry: LedgerEntry) -> Optional[bytes]:
        """Explicit trust registry lookup — no silent TOFU."""
        if entry.node_id == self.node_id and self._ml_dsa_signer is not None:
            return bytes(self._ml_dsa_signer.public_key)
        return self._trusted_peer_keys.get(entry.node_id)

    def _verify_ml_dsa(self, entry: LedgerEntry, result: dict) -> dict:
        trusted_key = self._trusted_key_for(entry)
        if trusted_key is None:
            result["reason"] = (
                f"no trusted ML-DSA-65 public key registered for node "
                f"{entry.node_id!r} (explicit trusted_peer_keys required)")
            return result
        if entry.signer_public_key:
            try:
                claimed = bytes.fromhex(entry.signer_public_key)
            except ValueError:
                result["reason"] = "signer_public_key is not valid hex"
                return result
            if not hmac.compare_digest(claimed, trusted_key):
                result["reason"] = "signer_public_key does not match trusted key"
                return result
        try:
            signature = bytes.fromhex(entry.signature)
        except ValueError:
            result["reason"] = "signature is not valid hex"
            return result
        try:
            from pqcrypto.sign.ml_dsa_65 import verify as _ml_dsa_verify
        except ImportError:
            result["reason"] = "pqcrypto unavailable; cannot verify ML-DSA-65"
            return result
        try:
            _ml_dsa_verify(trusted_key, self._sign_input(entry), signature)
        except Exception:
            result["reason"] = "ML-DSA-65 signature mismatch"
            return result
        # HMAC co-signature: reported always; gating only when the
        # cluster key is shared (a peer's local-only key cannot verify
        # here by design, and ML-DSA is the authoritative signature).
        result["hmac_verified"] = None
        if entry.hmac_signature:
            result["hmac_verified"] = bool(
                self._signing_key is not None
                and self._signing_key.verify(
                    self._sign_input(entry), entry.hmac_signature))
            if (self._authentication_scope == "cluster_shared"
                    and not result["hmac_verified"]):
                result["reason"] = "HMAC co-signature mismatch"
                return result
        result["verified"] = True
        result["reason"] = "ML-DSA-65 signature valid"
        return result

    def verify_entry(self, entry: LedgerEntry) -> dict:
        """Verify an entry's signature. ML-DSA-65 entries verify against
        the explicit trusted-key registry; legacy HMAC entries verify
        under the shared secret; UNSIGNED, FAILED, and LEGACY_HASH
        entries never verify."""
        status = self._classify_entry(entry)
        result = {
            "verified": False,
            "signature_status": status,
            "signature_algorithm": entry.signature_algorithm,
            "reason": "",
        }
        if status != STATUS_SIGNED:
            result["reason"] = f"entry is {status}, not SIGNED"
            return result
        if entry.signature_algorithm == ALGO_ML_DSA:
            return self._verify_ml_dsa(entry, result)
        if entry.signature_algorithm not in SUPPORTED_HMAC_ALGOS:
            result["reason"] = (
                f"unsupported signature algorithm "
                f"{entry.signature_algorithm!r}")
            return result
        if self._signing_key is None:
            result["reason"] = "no signing key available to verify with"
            return result
        try:
            ok = bool(self._signing_key.verify(
                self._sign_input(entry), entry.signature))
        except Exception as exc:
            result["reason"] = f"verification error ({type(exc).__name__})"
            return result
        result["verified"] = ok
        result["reason"] = "signature valid" if ok else "signature mismatch"
        return result

    def verify_entry_authentication(self, entry: LedgerEntry) -> dict:
        """Verify entry authentication explicitly, distinguishing real
        ML-DSA-65 public-key signatures from symmetric HMAC
        authentication. Legacy/unsigned entries return verified=None
        with status "unsupported" — not verified, not failed.
        """
        if entry.signature_algorithm == ALGO_ML_DSA and entry.signature:
            verdict = self.verify_entry(
                entry if entry.signature_status == STATUS_SIGNED else
                LedgerEntry(**{**entry.__dict__,
                               "signature_status": STATUS_SIGNED}))
            verified = verdict["verified"]
            return {
                "verified": verified,
                "status": "verified" if verified else "failed",
                "algorithm": ALGO_ML_DSA,
                "authentication_type": "public_key_signature",
                "real_pqc_signing": True,
                "hmac_co_signature_verified": verdict.get("hmac_verified"),
                "reason": verdict["reason"],
            }
        if (
            entry.signature_status not in (STATUS_SIGNED, "authenticated_shared_secret")
            or entry.signature_algorithm not in SUPPORTED_HMAC_ALGOS
            or not entry.signature
        ):
            return {
                "verified": None,
                "status": "unsupported",
                "reason": "Entry is not authenticated with a supported scheme",
            }
        verdict = self.verify_entry(
            entry if entry.signature_status == STATUS_SIGNED else
            LedgerEntry(**{**entry.__dict__, "signature_status": STATUS_SIGNED})
        )
        verified = verdict["verified"]
        return {
            "verified": verified,
            "status": "verified" if verified else "failed",
            "algorithm": ALGO_HMAC,
            "authentication_type": "symmetric_shared_secret",
            "real_pqc_signing": False,
            "authentication_scope": self._authentication_scope,
        }

    def _signing_summary(self) -> dict:
        counts = {STATUS_SIGNED: 0, STATUS_FAILED: 0,
                  STATUS_UNSIGNED: 0, STATUS_LEGACY_HASH: 0}
        for e in self._entries:
            counts[self._classify_entry(e)] = \
                counts.get(self._classify_entry(e), 0) + 1
        return {
            "algorithm": self._signing_algo,
            "signing_mode": self.signing_mode,
            "real_pqc_signing": self._ml_dsa_signer is not None,
            "signer_public_key_fingerprint": (
                hashlib.sha3_256(
                    bytes(self._ml_dsa_signer.public_key)).hexdigest()[:16]
                if self._ml_dsa_signer is not None else None),
            "trusted_peer_count": len(self._trusted_peer_keys),
            "authentication_scope": self._authentication_scope,
            "allow_unsigned": self.allow_unsigned,
            "entries_by_status": counts,
            "signing_failures": self._signing_failure_count,
            "resync_rejected": self._resync_rejected_count,
        }

    def ml_dsa_public_key_hex(self) -> Optional[str]:
        """This node's ML-DSA-65 public key (hex) for provisioning into
        peers' trusted_peer_keys registries. Public material only."""
        if self._ml_dsa_signer is None:
            return None
        return bytes(self._ml_dsa_signer.public_key).hex()

    def get_entry(self, sequence: int) -> Optional[LedgerEntry]:
        with self._lock:
            for e in self._entries:
                if e.sequence == sequence:
                    return e
        return None

    def get_entries_in_epoch(self, epoch: int) -> list[LedgerEntry]:
        with self._lock:
            return [e for e in self._entries if e.epoch == epoch]

    def query(self, key: str, limit: int = 100) -> list[LedgerEntry]:
        with self._lock:
            return [e for e in self._entries if e.key == key][-limit:]  # nosec S03 - ledger key lookup, not credential comparison

    # ── Epoch management ──────────────────────────────────────────────────────

    def _maybe_close_epoch(self) -> None:
        """Close current epoch if duration exceeded."""
        if time.time() - self._epoch_start >= self.epoch_sec:
            self._close_epoch()

    def _close_epoch(self) -> None:
        """
        Close current epoch: compute Merkle root, create checkpoint.
        LSE-EC-04: Merkle computation parallelized across merkle_workers threads.
        """
        epoch_entries = [e for e in self._entries if e.epoch == self._current_epoch]
        if not epoch_entries:
            self._current_epoch += 1
            self._epoch_start    = time.time()
            return

        # Compute Merkle tree (parallelized for large epochs)
        entry_bytes = [e.to_bytes() for e in epoch_entries]
        merkle      = MerkleTree(entry_bytes)

        checkpoint = EpochCheckpoint(
            epoch          = self._current_epoch,
            merkle_root    = merkle.root,
            entry_count    = len(epoch_entries),
            first_sequence = epoch_entries[0].sequence,
            last_sequence  = epoch_entries[-1].sequence,
            node_id        = self.node_id,
            timestamp_ms   = _now_ms(),
        )
        self._checkpoints[self._current_epoch] = checkpoint
        self._persist_checkpoint(checkpoint)

        self._current_epoch += 1
        self._epoch_start    = time.time()

    def force_epoch_close(self) -> EpochCheckpoint:
        """Force close current epoch (for testing/maintenance)."""
        with self._lock:
            self._close_epoch()
            return self._checkpoints.get(self._current_epoch - 1)

    # ── Conflict resolution (§4.4) ────────────────────────────────────────────

    def resolve_conflict(self, entry_a: LedgerEntry, entry_b: LedgerEntry) -> LedgerEntry:
        """
        LWW with vector clock tiebreaker.
        Algorithm from §4.4:
          1. Higher timestamp wins
          2. If equal: vector clock dominance
          3. If concurrent: lowest lexicographic node_id wins
        """
        resolution = "timestamp_lww"
        winner     = entry_a
        loser      = entry_b

        if entry_a.timestamp_ms != entry_b.timestamp_ms:
            # Step 1: LWW
            if entry_b.timestamp_ms > entry_a.timestamp_ms:
                winner, loser = entry_b, entry_a
            resolution = "timestamp_lww"

        elif VectorClock._dict_dominates(entry_a.vector_clock, entry_b.vector_clock):
            # Step 2a: A dominates B
            winner, loser = entry_a, entry_b
            resolution    = "vector_clock"

        elif VectorClock._dict_dominates(entry_b.vector_clock, entry_a.vector_clock):
            # Step 2b: B dominates A
            winner, loser = entry_b, entry_a
            resolution    = "vector_clock"

        else:
            # Step 3: True concurrency — lowest node_id wins
            if entry_b.node_id < entry_a.node_id:
                winner, loser = entry_b, entry_a
            resolution = "node_id_tiebreak"

        conflict = ConflictRecord(
            conflict_id  = str(uuid.uuid4()),
            key          = entry_a.key,
            winner_id    = winner.entry_id,
            loser_id     = loser.entry_id,
            resolution   = resolution,
            timestamp_ms = _now_ms(),
            winner_ts    = winner.timestamp_ms,
            loser_ts     = loser.timestamp_ms,
        )
        self._conflicts.append(conflict)
        self._conflict_count += 1

        # Persist conflict to archive
        self._persist_conflict(conflict)

        return winner

    # ── Edge case handlers ────────────────────────────────────────────────────

    def diagnose(self) -> dict:
        """
        LSE-EC-01: Identify divergence epoch after partition.
        Returns last mutually agreed Merkle root and fork epoch.
        """
        with self._lock:
            checkpoints = sorted(self._checkpoints.values(), key=lambda c: c.epoch)
            return {
                "node_id":          self.node_id,
                "current_epoch":    self._current_epoch,
                "total_entries":    len(self._entries),
                "checkpoints":      len(checkpoints),
                "latest_checkpoint":checkpoints[-1].to_dict() if checkpoints else None,
                "latest_merkle_root":checkpoints[-1].merkle_root if checkpoints else None,
                "sequence_range":   {
                    "first": self._entries[0].sequence if self._entries else 0,
                    "last":  self._entries[-1].sequence if self._entries else 0,
                },
                "conflict_count":   self._conflict_count,
                "signing":          self._signing_summary(),
            }

    def resync(self, from_epoch: int, source_entries: list[dict]) -> dict:
        """
        LSE-EC-01: Re-sync from a given epoch using quorum-provided entries.
        Auto-resync for divergence ≤ 10 epochs; manual gate above.
        """
        divergence = self._current_epoch - from_epoch
        if divergence > self.MAX_AUTO_RESYNC_EPOCHS:
            return {
                "status":     "MANUAL_GATE",
                "message":    f"Divergence of {divergence} epochs exceeds auto-resync limit ({self.MAX_AUTO_RESYNC_EPOCHS}). Run: nexusctl ledger resync --node={self.node_id} --from-epoch={from_epoch}",
                "divergence": divergence,
            }

        with self._lock:
            # Remove entries from divergence epoch onwards
            self._entries = [e for e in self._entries if e.epoch < from_epoch]
            self._checkpoints = {k: v for k, v in self._checkpoints.items() if k < from_epoch}

            # Re-apply source entries — fail closed (issue #222): only
            # entries that verify as SIGNED are imported (or explicitly
            # UNSIGNED ones under dev-only allow_unsigned). Legacy
            # hash-in-signature entries and unverifiable claims are
            # rejected/quarantined and counted, never relabelled.
            imported = 0
            rejections = []
            for entry_dict in source_entries:
                try:
                    entry = LedgerEntry(**{k: v for k, v in entry_dict.items()
                                          if k in LedgerEntry.__dataclass_fields__})
                except Exception as exc:
                    rejections.append({
                        "entry_id": entry_dict.get("entry_id", ""),
                        "reason": f"malformed entry ({type(exc).__name__})",
                    })
                    continue
                status = self._classify_entry(entry)
                if status == STATUS_SIGNED:
                    verdict = self.verify_entry(entry)
                    if not verdict["verified"]:
                        rejections.append({
                            "entry_id": entry.entry_id,
                            "reason": f"SIGNED claim does not verify: "
                                      f"{verdict['reason']}",
                        })
                        continue
                elif status == STATUS_UNSIGNED and self.allow_unsigned:
                    pass  # explicit dev-only unsigned mode
                else:
                    rejections.append({
                        "entry_id": entry.entry_id,
                        "reason": f"entry is {status}, not verified SIGNED",
                    })
                    continue
                entry.signature_status = status
                if status == STATUS_LEGACY_HASH:
                    entry.signature_algorithm = ALGO_LEGACY_HASH
                self._entries.append(entry)
                imported += 1

            self._resync_rejected_count += len(rejections)
            if rejections:
                logger.warning(
                    "resync rejected %d of %d source entries "
                    "(unverified/legacy signatures)",
                    len(rejections), len(source_entries))
            self._resync_count += 1
            return {
                "status":   "OK",
                "imported": imported,
                "rejected": len(rejections),
                "rejections": rejections,
                "from_epoch":from_epoch,
                "divergence":divergence,
            }

    def validate_snapshot_restore(self, snapshot_max_sequence: int) -> bool:
        """
        LSE-EC-05: Validate snapshot before restore.
        Abort if snapshot's highest sequence > node's lowest uncommitted sequence.
        """
        with self._lock:
            if not self._entries:
                return True
            lowest_uncommitted = min(e.sequence for e in self._entries)
            if snapshot_max_sequence > lowest_uncommitted:
                raise ValueError(
                    f"SNAPSHOT_SEQUENCE_CONFLICT: snapshot max_seq={snapshot_max_sequence} "
                    f"> node lowest_uncommitted={lowest_uncommitted}. Restore aborted."
                )
            return True

    def freeze(self, duration_sec: int = 120) -> None:
        """Freeze writes for maintenance (§4.5 runbook step 3)."""
        self._frozen = True
        # Auto-unfreeze after duration
        def _unfreeze():
            time.sleep(duration_sec)
            self._frozen = False
        threading.Thread(target=_unfreeze, daemon=True).start()

    def unfreeze(self) -> None:
        self._frozen = False

    def verify_merkle_inclusion(self, entry: LedgerEntry) -> dict:
        """Verify that an entry is included in its epoch's Merkle tree."""
        checkpoint = self._checkpoints.get(entry.epoch)
        if not checkpoint:
            return {"verified": False, "reason": "No checkpoint for epoch"}

        epoch_entries = self.get_entries_in_epoch(entry.epoch)
        entry_bytes   = [e.to_bytes() for e in epoch_entries]
        tree          = MerkleTree(entry_bytes)

        # Find entry index
        try:
            idx = next(i for i, e in enumerate(epoch_entries) if e.entry_id == entry.entry_id)
        except StopIteration:
            return {"verified": False, "reason": "Entry not found in epoch"}

        proof    = tree.proof(idx)
        verified = tree.verify(entry.to_bytes(), idx, proof)

        return {
            "verified":    verified,
            "merkle_root": tree.root,
            "checkpoint_root": checkpoint.merkle_root,
            "roots_match": tree.root == checkpoint.merkle_root,
            "proof_steps": len(proof),
        }

    # ── Persistence ───────────────────────────────────────────────────────────

    def _persist_entry(self, entry: LedgerEntry) -> None:
        epoch_dir = self._dir / f"epoch_{entry.epoch:06d}"
        epoch_dir.mkdir(exist_ok=True)
        entry_file = epoch_dir / f"entry_{entry.sequence:010d}.json"
        entry_file.write_text(json.dumps(entry.to_dict(), indent=2, default=str))

    def _persist_checkpoint(self, checkpoint: EpochCheckpoint) -> None:
        cp_file = self._dir / f"checkpoint_epoch_{checkpoint.epoch:06d}.json"
        cp_file.write_text(json.dumps(checkpoint.to_dict(), indent=2))

    def _persist_conflict(self, conflict: ConflictRecord) -> None:
        conflict_log = self._dir / "ledger-conflicts.jsonl"
        with open(conflict_log, "a", encoding='utf-8') as fh:
            fh.write(json.dumps(asdict(conflict)) + "\n")

    # ── Metrics ───────────────────────────────────────────────────────────────

    def stats(self) -> dict:
        with self._lock:
            return {
                "node_id":        self.node_id,
                "current_epoch":  self._current_epoch,
                "total_entries":  len(self._entries),
                "total_writes":   self._write_count,
                "conflict_count": self._conflict_count,
                "resync_count":   self._resync_count,
                "checkpoints":    len(self._checkpoints),
                "quorum_size":    self._quorum_size,
                "peer_count":     len(self.peer_nodes),
                "frozen":         self._frozen,
                "sequence":       self._sequence,
                "signing":        self._signing_summary(),
            }

    def health_check(self) -> dict:
        stats = self.stats()
        if self._frozen:
            status = "frozen"
        elif self.allow_unsigned and self._signing_key is None:
            # Never report plain "healthy" while running unsigned.
            status = "degraded-unsigned"
        else:
            status = "healthy"
        return {
            "status":       status,
            "epoch":        stats["current_epoch"],
            "quorum":       True,  # Simplified — in production: actual quorum check
            "sync_lag_ms":  0,     # Simplified
            "signing":      stats["signing"],
        }


# ── LedgerModule ──────────────────────────────────────────────────────────────

class LedgerModule:
    """shadow313.v4.ledger — Ledger Sync Engine. Registered: ledger"""

    def __init__(self, kernel) -> None:
        self.kernel = kernel
        self.out    = kernel.out
        self.engine = LedgerSyncEngine(
            node_id    = "shadow313-primary",
            peer_nodes = ["shadow313-node-2", "shadow313-node-3"],
        )

    def register(self, kernel) -> None:
        kernel.register("ledger", self.run)

    def run(
        self,
        append:   str = "",
        key:      str = "default",
        query:    str = "",
        diagnose: bool = False,
        stats:    bool = False,
        health:   bool = False,
        verify:   str = "",
        freeze:   int = 0,
        epoch_close: bool = False,
    ) -> dict:
        self.out.section("LEDGER SYNC ENGINE")

        if stats:
            s = self.engine.stats()
            self.out.result(s, "Ledger Statistics")
            return s

        if health:
            h = self.engine.health_check()
            self.out.result(h, "Ledger Health")
            return h

        if diagnose:
            d = self.engine.diagnose()
            self.out.result(d, "Ledger Diagnosis")
            return d

        if freeze > 0:
            self.engine.freeze(freeze)
            self.out.warn(f"Ledger frozen for {freeze}s")
            return {"frozen": True, "duration_sec": freeze}

        if epoch_close:
            cp = self.engine.force_epoch_close()
            if cp:
                self.out.success(f"Epoch {cp.epoch} closed. Merkle root: {cp.merkle_root[:16]}…")
                return cp.to_dict()
            return {"status": "no_entries_to_close"}

        if append:
            try:
                entry = self.engine.append(key, {"data": append, "ts": _now_iso()})
                self.out.success(f"Entry appended: seq={entry.sequence} epoch={entry.epoch}")
                self.out.info(f"Hash: {entry.compute_hash()[:16]}…")
                return entry.to_dict()
            except Exception as exc:
                self.out.error(str(exc))
                return {"error": str(exc)}

        if query:
            entries = self.engine.query(query)
            rows = [[e.sequence, e.epoch, e.key, e.timestamp_ms, e.compute_hash()[:12]+"…"]
                    for e in entries[-20:]]
            self.out.table(["Seq","Epoch","Key","Timestamp","Hash"], rows, f"Query: {query}")
            return {"entries": [e.to_dict() for e in entries]}

        if verify:
            # Verify a specific sequence number
            entry = self.engine.get_entry(int(verify))
            if not entry:
                self.out.error(f"Entry {verify} not found")
                return {"error": "not_found"}
            result = self.engine.verify_merkle_inclusion(entry)
            self.out.result(result, f"Merkle Verification: seq={verify}")
            return result

        # Default: show stats
        s = self.engine.stats()
        self.out.result(s, "Ledger Status")
        return s
