"""Source Scanner for Invisible Unicode, BIDI Trojan Source & Tag Block Glassworm."""
from __future__ import annotations

from pathlib import Path
from typing import Any

BIDI_CHARS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x061C}
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}


def scan_text_for_invisible_unicode(text: str, path: str = "<memory>") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for col, ch in enumerate(line, 1):
            cp = ord(ch)
            if cp in BIDI_CHARS:
                findings.append({"rule_id": "UNICODE_BIDI_TROJAN", "severity": "CRITICAL", "path": path, "line": line_no, "col": col, "codepoint": f"U+{cp:04X}"})
            elif 0xE0000 <= cp <= 0xE007F:
                findings.append({"rule_id": "UNICODE_TAG_BLOCK", "severity": "CRITICAL", "path": path, "line": line_no, "col": col, "codepoint": f"U+{cp:04X}"})
            elif cp in ZERO_WIDTH or (0xE0100 <= cp <= 0xE01EF):
                findings.append({"rule_id": "UNICODE_INVISIBLE_VARIATION", "severity": "HIGH", "path": path, "line": line_no, "col": col, "codepoint": f"U+{cp:04X}"})
    return findings


def scan_tree_invisible_unicode(root: str | Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in sorted(Path(root).rglob("*.py")):
        out.extend(scan_text_for_invisible_unicode(p.read_text(encoding="utf-8", errors="replace"), str(p)))
    return out
