"""Small shared validation helpers used across NEXUS modules."""

from __future__ import annotations

import re
from urllib.parse import unquote


def parse_ports(value: str) -> list[int]:
    """Parse comma-separated ports and inclusive ranges into validated TCP ports."""
    if not isinstance(value, str):
        raise TypeError("ports must be provided as a string")
    if not value.strip():
        return []

    ports: list[int] = []
    for raw_part in value.split(","):
        part = raw_part.strip()
        if not part:
            raise ValueError("empty port entry")
        if "-" in part:
            if part.count("-") != 1:
                raise ValueError(f"invalid port range: {part!r}")
            first, last = (piece.strip() for piece in part.split("-", 1))
            if not first.isdecimal() or not last.isdecimal():
                raise ValueError(f"invalid port range: {part!r}")
            start, end = int(first), int(last)
            if start > end:
                raise ValueError(f"reversed port range: {part!r}")
            if not 1 <= start <= 65535 or not 1 <= end <= 65535:
                raise ValueError(f"port range outside 1..65535: {part!r}")
            ports.extend(range(start, end + 1))
            continue

        if not part.isdecimal():
            raise ValueError(f"invalid port: {part!r}")
        port = int(part)
        if not 1 <= port <= 65535:
            raise ValueError(f"port outside 1..65535: {port}")
        ports.append(port)

    return ports


def sanitise_filename(value: str, replacement: str = "_") -> str:
    """Return a single safe filename component; never preserve path traversal."""
    if not isinstance(value, str):
        raise TypeError("filename must be a string")
    if not replacement or any(char not in "-_" for char in replacement):
        raise ValueError("replacement must be '_' or '-'")

    decoded = unquote(value).replace("\\", "/")
    name = decoded.rsplit("/", 1)[-1]
    name = "".join(
        char if char.isascii() and (char.isalnum() or char in "._-") else replacement
        for char in name
        if char.isprintable()
    )
    name = re.sub(r"\.{2,}", ".", name).strip(" .")
    if not name or name in {".", ".."}:
        return replacement
    return name


__all__ = ["parse_ports", "sanitise_filename"]
