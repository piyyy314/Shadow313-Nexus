"""Layer 8 — SLSA Provenance, PEP 740 Attestation & Wheel Hash Drift Verifier."""
from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any


def check_pep740_attestation(release_meta: dict[str, Any]) -> dict[str, Any]:
    """Check whether PyPI release metadata includes PEP 740 Sigstore attestations & VCS link."""
    findings: list[dict[str, Any]] = []
    pkg = str(release_meta.get("name", "unknown"))
    has_attestation = bool(release_meta.get("attestations"))
    project_urls = release_meta.get("project_urls") or {}
    has_vcs = any(
        any(host in str(u).lower() for host in ("github.com", "gitlab.com", "codeberg.org"))
        for u in project_urls.values()
    )
    if not has_attestation:
        findings.append({
            "rule_id": "SLSA-NO-PEP740",
            "severity": "MEDIUM",
            "package": pkg,
            "message": f"Package '{pkg}' lacks PEP 740 Trusted Publisher attestation.",
        })
    if not has_vcs:
        findings.append({
            "rule_id": "SLSA-NO-VCS-URL",
            "severity": "MEDIUM",
            "package": pkg,
            "message": f"Package '{pkg}' declares no verifiable source repository URL.",
        })
    return {"package": pkg, "pep740_verified": has_attestation, "has_vcs_url": has_vcs, "findings": findings}


def verify_wheel_hash_against_lock(wheel_path: str | Path, expected_sha256: str) -> dict[str, Any]:
    """Detect xz-utils style artifact substitution between built wheel and committed lockfile."""
    p = Path(wheel_path)
    h = hashlib.sha256()
    with p.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    actual = h.hexdigest()
    matched = hmac.compare_digest(actual.lower(), expected_sha256.lower().strip())
    findings = []
    if not matched:
        findings.append({
            "rule_id": "SLSA-WHEEL-HASH-DRIFT",
            "severity": "CRITICAL",
            "artifact": p.name,
            "expected": expected_sha256,
            "actual": actual,
            "message": f"Wheel SHA-256 drift detected on {p.name} (possible release substitution).",
        })
    return {"artifact": p.name, "matched": matched, "sha256": actual, "findings": findings}


def check_sdist_wheel_time_delta(sdist_iso: str, wheel_iso: str, max_hours: float = 24.0) -> dict[str, Any]:
    """Flag suspiciously large upload gaps between sdist tarball and binary wheel."""
    t_sdist = datetime.fromisoformat(sdist_iso.replace("Z", "+00:00"))
    t_wheel = datetime.fromisoformat(wheel_iso.replace("Z", "+00:00"))
    delta_hours = abs((t_wheel - t_sdist).total_seconds()) / 3600.0
    suspicious = delta_hours > max_hours
    findings = []
    if suspicious:
        findings.append({
            "rule_id": "SLSA-UPLOAD-DELTA",
            "severity": "HIGH",
            "delta_hours": round(delta_hours, 2),
            "message": f"sdist/wheel upload time delta ({delta_hours:.1f}h) exceeds {max_hours}h threshold.",
        })
    return {"delta_hours": round(delta_hours, 2), "suspicious": suspicious, "findings": findings}


def verify_installed_record_hashes(dist_info_dir: str | Path) -> dict[str, Any]:
    """Offline verification of installed site-packages files against dist-info/RECORD."""
    dpath = Path(dist_info_dir)
    record_file = dpath / "RECORD"
    site_root = dpath.parent
    mismatches: list[str] = []
    checked = 0
    if not record_file.is_file():
        return {"verified": False, "checked": 0, "mismatches": ["RECORD_MISSING"]}

    with record_file.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        for row in reader:
            if len(row) < 2 or not row[1].startswith("sha256="):
                continue
            rel_file, digest_b64 = row[0], row[1].split("=", 1)[1]
            target = (site_root / rel_file).resolve()
            if not target.is_file():
                mismatches.append(f"missing:{rel_file}")
                continue
            raw_digest = hashlib.sha256(target.read_bytes()).digest()
            actual_b64 = base64.urlsafe_b64encode(raw_digest).rstrip(b"=").decode("ascii")
            checked += 1
            if not hmac.compare_digest(actual_b64, digest_b64):
                mismatches.append(f"hash_mismatch:{rel_file}")
    return {"verified": not mismatches, "checked": checked, "mismatches": mismatches}


def invoke_slsa_verifier_cli(artifact_path: str | Path, provenance_path: str | Path, source_uri: str) -> dict[str, Any]:
    """Optional wrapper around slsa-verifier binary when installed on runner."""
    binary = shutil.which("slsa-verifier")
    if not binary:
        return {"available": False, "verified": False, "message": "slsa-verifier CLI not installed"}
    proc = subprocess.run(
        [
            binary,
            "verify-artifact",
            str(artifact_path),
            "--provenance-path",
            str(provenance_path),
            "--source-uri",
            source_uri,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return {"available": True, "verified": proc.returncode == 0, "stderr": proc.stderr[:1000]}
