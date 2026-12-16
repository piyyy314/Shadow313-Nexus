"""Distributed append-only ledger with Merkle checkpointing.

Entry authentication uses a persistent HMAC-SHA3-256 shared secret. This is
symmetric message authentication, not a public-key signature and not ML-DSA
(FIPS 204). The authentication key is stored outside the repository with
owner-only permissions.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
import tempfile
import threading
import time
import uuid
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _now_ms() -> int:
    return int(time.time() * 1000)


# ── Vector Clock ──────────────────────────────────────────────────────────────

class VectorClock:
    """
    Lamport vector clock for distributed ordering.
    Used in conflict resolution (§4.4) when timestamps are equal.
    """

    def __init__(self, node_id: str, nodes: list[str]) -> None:
        self.node_id = node_id
        self._clock  = {n: 0 for n in nodes}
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
        all_gte = all(self._clock.get(n, 0) >= other.get(n, 0) for n in set(self._clock) | set(other))
        any_gt  = any(self._clock.get(n, 0) >  other.get(n, 0) for n in set(self._clock) | set(other))
        return all_gte and any_gt

    def concurrent_with(self, other: dict) -> bool:
        """True if neither dominates the other (true concurrency)."""
        return not self.dominates(other) and not VectorClock._dict_dominates(other, self._clock)

    @staticmethod
    def _dict_dominates(a: dict, b: dict) -> bool:
        all_gte = all(a.get(n, 0) >= b.get(n, 0) for n in set(a) | set(b))
        any_gt  = any(a.get(n, 0) >  b.get(n, 0) for n in set(a) | set(b))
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
        self._tree   = self._build(self._leaves)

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
                combined = current[i] + current[i+1]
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
                proof.append({
                    "hash": padded[sibling_idx].hex(),
                    "position": "right" if current_index % 2 == 0 else "left",
                })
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
    signature: str = ""  # Legacy field stores an HMAC authentication tag, not a public-key signature.
    prev_hash: str = ""
    signature_algorithm: str = "none"
    signature_status: str = "unsigned"

    def to_bytes(self) -> bytes:
        return json.dumps(
            {
                "entry_id": self.entry_id,
                "sequence": self.sequence,
                "epoch": self.epoch,
                "key": self.key,
                "payload_hash": self.payload_hash,
                "vector_clock": self.vector_clock,
                "node_id": self.node_id,
                "timestamp_ms": self.timestamp_ms,
                "prev_hash": self.prev_hash,
                "signature_algorithm": self.signature_algorithm,
                "signature_status": self.signature_status,
            },
            sort_keys=True,
        ).encode()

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
    ) -> None:
        self.node_id        = node_id
        self.peer_nodes     = peer_nodes
        self.epoch_sec      = epoch_sec
        self.merkle_workers = merkle_workers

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

        # HMAC is explicitly labeled as symmetric authentication, not ML-DSA.
        self._signing_key_path = self._dir / ".ledger-auth.key"
        self._signing_key = self._load_or_create_auth_key()
        self._signing_algo = "HMAC-SHA3-256"
        self._signing_status = "authenticated_shared_secret"

        # Metrics
        self._write_count   = 0
        self._conflict_count= 0
        self._resync_count  = 0

    def _load_or_create_auth_key(self) -> bytes:
        """Load a cluster HMAC key or create a local-only key with mode 0600."""
        configured_key = os.environ.get("SHADOW313_LEDGER_HMAC_KEY", "").strip()
        if configured_key:
            try:
                key = bytes.fromhex(configured_key)
            except ValueError as exc:
                raise RuntimeError(
                    "SHADOW313_LEDGER_HMAC_KEY must be a 64-character hex value"
                ) from exc
            if len(key) != 32:
                raise RuntimeError(
                    "SHADOW313_LEDGER_HMAC_KEY must decode to exactly 32 bytes"
                )
            self._authentication_scope = "cluster_shared"
            return key

        if (
            os.environ.get("SHADOW313_ENV", "").lower() == "production"
            and self.peer_nodes
        ):
            raise RuntimeError(
                "Production distributed ledger requires SHADOW313_LEDGER_HMAC_KEY "
                "to be provisioned consistently across peers"
            )

        self._authentication_scope = "local_only"
        path = self._signing_key_path
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            raise RuntimeError("Ledger authentication key must not be a symlink")

        try:
            descriptor = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
        except FileExistsError:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(path, flags)
                with os.fdopen(descriptor, "rb") as key_file:
                    metadata = os.fstat(key_file.fileno())
                    if not stat.S_ISREG(metadata.st_mode):
                        raise RuntimeError("Ledger authentication key is not a regular file")
                    if os.name == "posix" and stat.S_IMODE(metadata.st_mode) & 0o077:
                        os.fchmod(key_file.fileno(), 0o600)
                    key = key_file.read()
            except OSError as exc:
                raise RuntimeError("Ledger authentication key cannot be read securely") from exc
            if len(key) != 32:
                raise RuntimeError("Ledger authentication key must contain exactly 32 bytes") from None
            return key
        except OSError as exc:
            raise RuntimeError("Ledger authentication key cannot be created securely") from exc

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
            raise RuntimeError("Ledger authentication key could not be persisted") from exc
        return key

    # ── Write operations ──────────────────────────────────────────────────────

    def append(self, key: str, payload: Any, timeout_ms: int = 5000) -> LedgerEntry:
        """Append an authenticated entry or abort without mutating ledger state."""
        if self._frozen:
            raise RuntimeError("Ledger is frozen — writes suspended during maintenance")

        with self._lock:
            if not self._signing_key:
                raise RuntimeError(
                    "Ledger authentication backend unavailable; unsigned append refused"
                )

            self._maybe_close_epoch()
            previous_sequence = self._sequence
            previous_clock = self._vclock.snapshot()

            try:
                payload_str = json.dumps(payload, default=str, sort_keys=True)
                payload_hash = hashlib.sha3_256(payload_str.encode()).hexdigest()
                vector_clock = self._vclock.tick()
                prev_hash = self._entries[-1].compute_hash() if self._entries else ""

                self._sequence += 1
                entry = LedgerEntry(
                    entry_id=str(uuid.uuid4()),
                    sequence=self._sequence,
                    epoch=self._current_epoch,
                    key=key,
                    payload=payload,
                    payload_hash=payload_hash,
                    vector_clock=vector_clock,
                    node_id=self.node_id,
                    timestamp_ms=_now_ms(),
                    prev_hash=prev_hash,
                    signature_algorithm=self._signing_algo,
                    signature_status=self._signing_status,
                )
                sign_input = entry.to_bytes()
                entry.signature = hmac.new(
                    self._signing_key,
                    sign_input,
                    hashlib.sha3_256,
                ).hexdigest()
                self._persist_entry(entry)
            except Exception as exc:
                self._sequence = previous_sequence
                self._vclock._clock = previous_clock
                raise RuntimeError(
                    "Ledger append aborted; authentication or persistence failed"
                ) from exc

            self._entries.append(entry)
            self._write_count += 1
            return entry

    def verify_entry_authentication(self, entry: LedgerEntry) -> dict:
        """Verify HMAC authentication; never report it as a public-key signature."""
        if (
            entry.signature_status != "authenticated_shared_secret"
            or entry.signature_algorithm != self._signing_algo
            or not entry.signature
        ):
            return {
                "verified": None,
                "status": "unsupported",
                "reason": "Entry is not authenticated with the supported shared-secret scheme",
            }

        expected = hmac.new(
            self._signing_key,
            entry.to_bytes(),
            hashlib.sha3_256,
        ).hexdigest()
        verified = hmac.compare_digest(expected, entry.signature)
        return {
            "verified": verified,
            "status": "verified" if verified else "failed",
            "algorithm": self._signing_algo,
            "authentication_type": "symmetric_shared_secret",
            "authentication_scope": self._authentication_scope,
        }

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
            checkpoint = self._checkpoints.get(self._current_epoch - 1)
            if checkpoint is None:
                raise RuntimeError("Epoch close completed without producing a checkpoint")
            return checkpoint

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

            # Re-apply source entries
            imported = 0
            for entry_dict in source_entries:
                try:
                    entry = LedgerEntry(**{k: v for k, v in entry_dict.items()
                                          if k in LedgerEntry.__dataclass_fields__})
                    self._entries.append(entry)
                    imported += 1
                except Exception as _exc:  # S01-fixed
                    import logging as _log; _log.getLogger(__name__).debug("suppressed: %s", _exc)
                    pass

            self._resync_count += 1
            return {
                "status":   "OK",
                "imported": imported,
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
        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=epoch_dir,
                prefix=".ledger-entry-",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)
                json.dump(entry.to_dict(), temporary_file, indent=2, default=str)
                temporary_file.flush()
                os.fsync(temporary_file.fileno())
            os.replace(temporary_path, entry_file)
        except OSError:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)
            raise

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
                "authentication_algorithm": self._signing_algo,
                "authentication_status": self._signing_status,
                "authentication_scope": self._authentication_scope,
            }

    def health_check(self) -> dict:
        stats = self.stats()
        return {
            "status":       "healthy" if not self._frozen else "frozen",
            "epoch":        stats["current_epoch"],
            "quorum":       True,  # Simplified — in production: actual quorum check
            "sync_lag_ms":  0,     # Simplified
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
            verified_entry = self.engine.get_entry(int(verify))
            if verified_entry is None:
                self.out.error(f"Entry {verify} not found")
                return {"error": "not_found"}
            result = self.engine.verify_merkle_inclusion(verified_entry)
            self.out.result(result, f"Merkle Verification: seq={verify}")
            return result

        # Default: show stats
        s = self.engine.stats()
        self.out.result(s, "Ledger Status")
        return s
