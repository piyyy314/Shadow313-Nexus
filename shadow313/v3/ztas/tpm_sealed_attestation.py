"""Shadow313 v3 ZTAS — Software-Simulated TPM 2.0 PCR Sealing & Probe Attestation."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass
class SealedProbeRecord:
    probe_id: str
    symbol: str
    pcr_index: int
    bytecode_sha3_256: str
    pcr_digest: str
    sealed_mac: str
    provenance_class: str = "SIMULATION"


@dataclass
class ProbeVerificationResult:
    probe_id: str
    pcr_match: bool
    bytecode_match: bool
    verified: bool
    provenance_class: str = "SIMULATION"


class SimulatedTPM2:
    def __init__(self, seed_key: bytes | None = None) -> None:
        self._seal_key = seed_key or secrets.token_bytes(32)
        self._pcrs: dict[int, bytes] = {idx: b"\x00" * 32 for idx in range(24)}

    def pcr_extend(self, pcr_index: int, measurement: bytes) -> str:
        prev = self._pcrs.get(pcr_index, b"\x00" * 32)
        updated = hashlib.sha3_256(prev + measurement).digest()
        self._pcrs[pcr_index] = updated
        return updated.hex()

    def pcr_read(self, pcr_index: int) -> str:
        return self._pcrs.get(pcr_index, b"\x00" * 32).hex()

    def seal_digest(self, payload: bytes) -> str:
        return hmac.new(self._seal_key, payload, hashlib.sha3_256).hexdigest()

    def verify_seal(self, payload: bytes, expected_mac: str) -> bool:
        return hmac.compare_digest(self.seal_digest(payload), expected_mac)


class TPMSealedAttestationEngine:
    def __init__(self, tpm: SimulatedTPM2 | None = None, default_pcr: int = 16) -> None:
        self.tpm = tpm or SimulatedTPM2()
        self.default_pcr = default_pcr
        self._probes: dict[str, SealedProbeRecord] = {}
        self._tamper_events: list[str] = []

    def load_and_seal_probe(self, probe_id: str, symbol: str, bytecode: bytes) -> SealedProbeRecord:
        digest = hashlib.sha3_256(bytecode).hexdigest()
        pcr_val = self.tpm.pcr_extend(self.default_pcr, bytecode)
        mac = self.tpm.seal_digest(f"{probe_id}:{symbol}:{digest}:{pcr_val}".encode())
        rec = SealedProbeRecord(probe_id, symbol, self.default_pcr, digest, pcr_val, mac)
        self._probes[probe_id] = rec
        return rec

    def verify_probe_integrity(self, probe_id: str, current_bytecode: bytes) -> ProbeVerificationResult:
        rec = self._probes.get(probe_id)
        if rec is None:
            self._tamper_events.append(f"unknown_probe:{probe_id}")
            return ProbeVerificationResult(probe_id, False, False, False)
        curr_digest = hashlib.sha3_256(current_bytecode).hexdigest()
        b_ok = hmac.compare_digest(curr_digest, rec.bytecode_sha3_256)
        curr_pcr = self.tpm.pcr_read(rec.pcr_index)
        p_ok = hmac.compare_digest(curr_pcr, rec.pcr_digest)
        s_ok = self.tpm.verify_seal(f"{rec.probe_id}:{rec.symbol}:{curr_digest}:{curr_pcr}".encode(), rec.sealed_mac)
        verified = b_ok and p_ok and s_ok
        if not verified:
            self._tamper_events.append(f"integrity_mismatch:{probe_id}")
        return ProbeVerificationResult(probe_id, p_ok, b_ok, verified)

    def get_full_attestation_report(self) -> dict[str, Any]:
        return {
            "provenance_class": "SIMULATION",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "probes_sealed": len(self._probes),
            "pcr_index": self.default_pcr,
            "pcr_value": self.tpm.pcr_read(self.default_pcr),
            "tamper_detected": bool(self._tamper_events),
            "tamper_events": list(self._tamper_events),
        }
