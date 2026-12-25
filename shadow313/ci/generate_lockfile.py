"""Hash-Pinned Lockfile Entry Builder for Offline & Wheel Verification."""
from __future__ import annotations

import hashlib
from pathlib import Path


def generate_wheel_hash_lock(wheel_dir: str | Path) -> str:
    lines = ["# Shadow313 Hash-Pinned Wheel Manifest (SHA-256)"]
    for whl in sorted(Path(wheel_dir).glob("*.whl")):
        digest = hashlib.sha256(whl.read_bytes()).hexdigest()
        name_ver = whl.name.split("-")[:2]
        if len(name_ver) == 2:
            lines.append(f"{name_ver[0]}=={name_ver[1]} --hash=sha256:{digest}")
    return "\n".join(lines) + "\n"
