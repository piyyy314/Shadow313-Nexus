"""Layer 11 — UTS #39 Skeleton Confusable & Mixed-Script Identifier Scanner."""
from __future__ import annotations

import ast
import unicodedata
from pathlib import Path
from typing import Any

# 55 Cyrillic & Greek homoglyphs that NFKC does NOT fold to ASCII Latin
CONFUSABLE_SKELETON_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w", "к": "k",
    "м": "m", "т": "t", "в": "b", "н": "h",
    # Cyrillic uppercase
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M",
    "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "У": "Y", "Х": "X", "Ѕ": "S", "І": "I", "Ј": "J",
    # Greek lowercase & uppercase
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k",
    "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z",
    "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}


def skeleton(identifier: str) -> str:
    """Compute UTS #39 confusable skeleton string."""
    nfkd = unicodedata.normalize("NFKD", identifier)
    stripped = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    mapped = "".join(CONFUSABLE_SKELETON_MAP.get(ch, ch) for ch in stripped)
    return unicodedata.normalize("NFKD", mapped)


def _char_script(ch: str) -> str:
    if ch.isascii():
        return "LATIN" if ch.isalpha() else "COMMON"
    name = unicodedata.name(ch, "")
    for script in ("CYRILLIC", "GREEK", "ARABIC", "HEBREW", "CJK"):
        if script in name:
            return script
    return "OTHER"


def check_mixed_script_identifiers(identifiers: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for ident in identifiers:
        scripts = {_char_script(ch) for ch in ident if ch.isalpha()}
        if len(scripts) > 1 or ("CYRILLIC" in scripts or "GREEK" in scripts):
            findings.append({
                "rule_id": "UTS39_MIXED_OR_CONFUSABLE_SCRIPT",
                "severity": "HIGH",
                "identifier": ident,
                "skeleton": skeleton(ident),
                "scripts": sorted(scripts),
            })
    return findings


def check_combining_chars(identifier: str) -> bool:
    nfkd = unicodedata.normalize("NFKD", identifier)
    return any(unicodedata.combining(ch) for ch in nfkd)


def check_skeleton_collisions(identifiers: list[str]) -> list[dict[str, Any]]:
    by_skel: dict[str, set[str]] = {}
    for ident in identifiers:
        by_skel.setdefault(skeleton(ident), set()).add(ident)
    collisions: list[dict[str, Any]] = []
    for skel, distinct in by_skel.items():
        if len(distinct) > 1:
            collisions.append({
                "rule_id": "UTS39_SKELETON_COLLISION",
                "severity": "CRITICAL",
                "skeleton": skel,
                "identifiers": sorted(distinct),
            })
    return collisions


def check_ast_confusables(source_code: str, filename: str = "<memory>") -> list[dict[str, Any]]:
    """AST-level identifier & import scanner — ignores docstrings and string literals."""
    tree = ast.parse(source_code, filename=filename)
    identifiers: list[str] = []
    findings: list[dict[str, Any]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            identifiers.append(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            identifiers.append(node.name)
        elif isinstance(node, ast.arg):
            identifiers.append(node.arg)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                identifiers.append(alias.name)
                if not alias.name.isascii():
                    findings.append({
                        "rule_id": "UTS39_IMPORT_CONFUSABLE",
                        "severity": "CRITICAL",
                        "file": filename,
                        "module": alias.name,
                        "skeleton": skeleton(alias.name),
                    })
        elif isinstance(node, ast.ImportFrom) and node.module:
            identifiers.append(node.module)
            if not node.module.isascii():
                findings.append({
                    "rule_id": "UTS39_IMPORT_CONFUSABLE",
                    "severity": "CRITICAL",
                    "file": filename,
                    "module": node.module,
                    "skeleton": skeleton(node.module),
                })

    for item in check_mixed_script_identifiers(sorted(set(identifiers))):
        findings.append({"file": filename, **item})
    for item in check_skeleton_collisions(identifiers):
        findings.append({"file": filename, **item})
    return findings


def scan_directory_confusables(root: str | Path) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for py_file in sorted(Path(root).rglob("*.py")):
        try:
            src = py_file.read_text(encoding="utf-8", errors="replace")
            results.extend(check_ast_confusables(src, str(py_file)))
        except SyntaxError:
            continue
    return results
