"""Stage 13 — Markdown & SARIF 2.1.0 Supply-Chain Gate Reporter."""
from __future__ import annotations

from typing import Any

from shadow313.modules.cicd.cicd import SARIFBuilder


def render_markdown_summary(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "### Shadow313 12-Layer Supply-Chain Gate: PASS (0 findings)\n"
    lines = [
        "### Shadow313 12-Layer Supply-Chain Gate Findings",
        "",
        "| Severity | Rule ID | Target | Detail |",
        "|---|---|---|---|",
    ]
    for f in findings:
        target = f.get("package") or f.get("path") or f.get("artifact") or "-"
        msg = str(f.get("message") or f.get("detail") or f.get("rule_id"))
        lines.append(f"| {f.get('severity', 'INFO')} | `{f.get('rule_id', 'S313')}` | `{target}` | {msg} |")
    return "\n".join(lines) + "\n"


def build_sarif_report(findings: list[dict[str, Any]]) -> dict[str, Any]:
    builder = SARIFBuilder(tool_name="shadow313-supply-chain", tool_version="4.0.1")
    for f in findings:
        builder.add_finding(
            rule_id=str(f.get("rule_id", "S313-CI")),
            message=str(f.get("message") or f.get("detail") or "Supply-chain finding"),
            level=str(f.get("severity", "medium")).lower(),
            file_path=str(f.get("path", "requirements.lock")),
            line=int(f.get("line") or 1),
        )
    return builder.build()
