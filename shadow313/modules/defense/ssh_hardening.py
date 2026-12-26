"""Paramiko & SSH Transport Cryptographic Hardening (CVE-2026-44405 SHA-1 Mitigation)."""
from __future__ import annotations

from typing import Any

APPROVED_SSH_DIGESTS: tuple[str, ...] = (
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
)
APPROVED_SSH_KEY_TYPES: tuple[str, ...] = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp256",
    "rsa-sha2-512",
    "rsa-sha2-256",
)
APPROVED_SSH_KEX: tuple[str, ...] = (
    "sntrup761x25519-sha512@openssh.com",
    "mlkem768x25519-sha256",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp384",
)
BANNED_SHA1_ALGORITHMS: frozenset[str] = frozenset({
    "ssh-rsa",
    "ssh-dss",
    "hmac-sha1",
    "hmac-sha1-96",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
})


def apply_hardened_ssh_options(security_options: Any) -> dict[str, tuple[str, ...]]:
    """Disable SHA-1 primitives on a Paramiko SecurityOptions-compatible object."""
    avail_digests = getattr(security_options, "digests", ())
    avail_keys = getattr(security_options, "key_types", ())
    avail_kex = getattr(security_options, "kex", ())

    filtered_digests = tuple(d for d in APPROVED_SSH_DIGESTS if not avail_digests or d in avail_digests) or APPROVED_SSH_DIGESTS[:2]
    filtered_keys = tuple(k for k in APPROVED_SSH_KEY_TYPES if not avail_keys or k in avail_keys) or ("ssh-ed25519",)
    filtered_kex = tuple(x for x in APPROVED_SSH_KEX if not avail_kex or x in avail_kex) or ("curve25519-sha256",)

    security_options.digests = filtered_digests
    security_options.key_types = filtered_keys
    security_options.kex = filtered_kex
    return {"digests": filtered_digests, "key_types": filtered_keys, "kex": filtered_kex}


def create_hardened_ssh_transport(sock: Any) -> Any:
    """Instantiate a Paramiko Transport with CVE-2026-44405 SHA-1 algorithms stripped."""
    import paramiko

    transport = paramiko.Transport(sock)
    apply_hardened_ssh_options(transport.get_security_options())
    return transport


def audit_ssh_algorithms(negotiated: dict[str, list[str]]) -> dict[str, Any]:
    """Audit SSH kex/key/mac lists for legacy SHA-1 (CVE-2026-44405) & hybrid PQC readiness."""
    all_algos = {
        a.strip().lower()
        for group in ("kex", "key_types", "macs")
        for a in (negotiated.get(group) or [])
    }
    sha1_hits = sorted(a for a in all_algos if a in BANNED_SHA1_ALGORITHMS or "sha1" in a)
    has_hybrid_pqc = any(
        pqc in all_algos for pqc in ("sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256")
    )
    return {
        "cve_2026_44405_mitigated": len(sha1_hits) == 0,
        "sha1_exposures": sha1_hits,
        "hybrid_pqc_kex_present": has_hybrid_pqc,
        "status": "COMPLIANT_PQC_HYBRID" if (not sha1_hits and has_hybrid_pqc) else ("SHA1_VULNERABLE" if sha1_hits else "CLASSICAL_SHA2_SAFE"),
    }
