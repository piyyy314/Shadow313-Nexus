"""Safe HTML/PDF rendering for ShiatoAli forensic case reports."""

from __future__ import annotations

import html
from collections.abc import Mapping
from typing import Any


def _escape(value: Any, *, limit: int = 500) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)[:limit]


def render_case_report_html(
    case: Mapping[str, Any],
    manifest: Mapping[str, Any],
    assessment: Mapping[str, Any],
) -> str:
    """Render an analyst report using escaped metadata and no raw telemetry."""
    case_id = _escape(case.get("case_id"), limit=120)
    title = _escape(case.get("title"), limit=255)
    status = _escape(case.get("status"), limit=80)
    priority = _escape(case.get("priority"), limit=40)
    digest = _escape(manifest.get("manifest_sha256"), limit=64)
    generated_at = _escape(manifest.get("generated_at"), limit=80)

    event_rows = []
    for item in manifest.get("events", []):
        metadata = item.get("metadata", {}) if isinstance(item, Mapping) else {}
        event_rows.append(
            "<tr>"
            f"<td>{_escape(metadata.get('event_id'), limit=100)}</td>"
            f"<td>{_escape(metadata.get('timestamp'), limit=80)}</td>"
            f"<td>{_escape(metadata.get('host'), limit=255)}</td>"
            f"<td>{_escape(metadata.get('event_type'), limit=100)}</td>"
            f"<td>{_escape(metadata.get('severity'), limit=40)}</td>"
            "</tr>"
        )
    alert_rows = []
    for item in manifest.get("alerts", []):
        metadata = item.get("metadata", {}) if isinstance(item, Mapping) else {}
        alert_rows.append(
            "<tr>"
            f"<td>{_escape(metadata.get('alert_id'), limit=100)}</td>"
            f"<td>{_escape(metadata.get('rule_id'), limit=100)}</td>"
            f"<td>{_escape(metadata.get('severity'), limit=40)}</td>"
            f"<td>{_escape(metadata.get('title'), limit=255)}</td>"
            "</tr>"
        )

    limitations = assessment.get("limitations", [])
    limitation_items = "".join(f"<li>{_escape(item)}</li>" for item in limitations[:30])
    candidates = assessment.get("candidates", [])
    candidate_items = []
    for candidate in candidates[:30]:
        if isinstance(candidate, Mapping):
            candidate_items.append(
                "<li>"
                f"{_escape(candidate.get('event_id'), limit=100)} — "
                f"{_escape(candidate.get('reason') or candidate.get('summary'), limit=500)}"
                "</li>"
            )
        else:
            candidate_items.append(f"<li>{_escape(candidate)}</li>")

    assessment_status = _escape(assessment.get("status"), limit=80)
    assessment_text = _escape(assessment.get("assessment"), limit=2000)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>ShiatoAli Forensic Case Report — {case_id}</title>
<style>
body{{font:14px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;
 padding:0 1rem;color:#18212b}}
h1,h2{{line-height:1.2}}table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #cbd5e1;padding:.45rem;text-align:left;overflow-wrap:anywhere}}
th{{background:#f1f5f9}}.digest{{font-family:monospace;overflow-wrap:anywhere}}
</style>
</head>
<body>
<h1>ShiatoAli Forensic Case Report</h1>
<p><strong>Case:</strong> {case_id}</p>
<p><strong>Title:</strong> {title}</p>
<p><strong>Status:</strong> {status} · <strong>Priority:</strong> {priority}</p>
<p><strong>Generated:</strong> {generated_at}</p>
<h2>Evidence integrity</h2>
<p>Manifest SHA-256: <span class="digest">{digest}</span></p>
<p>Events: {int(manifest.get("event_count", 0))} · Alerts: {int(manifest.get("alert_count", 0))}</p>
<h2>Linked events</h2>
<table>
<thead><tr><th>Event ID</th><th>Timestamp</th><th>Host</th>
<th>Type</th><th>Severity</th></tr></thead>
<tbody>{''.join(event_rows) or '<tr><td colspan="5">No linked events.</td></tr>'}</tbody></table>
<h2>Linked alerts</h2>
<table><thead><tr><th>Alert ID</th><th>Rule</th><th>Severity</th><th>Title</th></tr></thead>
<tbody>{''.join(alert_rows) or '<tr><td colspan="4">No linked alerts.</td></tr>'}</tbody></table>
<h2>Analyst assessment</h2>
<p><strong>Status:</strong> {assessment_status}</p>
<p>{assessment_text}</p>
<h3>Candidate evidence</h3><ul>{''.join(candidate_items) or '<li>No candidates recorded.</li>'}</ul>
<h3>Limitations</h3><ul>{limitation_items or '<li>No limitations recorded.</li>'}</ul>
<p>This report is an evidence summary, not an attribution or a substitute for analyst validation.
Raw event payloads are intentionally omitted.</p>
</body>
</html>"""


def render_case_report_pdf(html_document: str) -> bytes:
    """Render HTML to PDF using the optional WeasyPrint dependency."""
    try:
        from weasyprint import HTML
    except ImportError as exc:
        message = "PDF export requires an optional dependency."
        message += " Install with: pip install 'shadow313-nexus[reports]'"
        raise RuntimeError(message) from exc
    result = HTML(string=html_document).write_pdf()
    if not isinstance(result, bytes) or not result.startswith(b"%PDF-"):
        raise RuntimeError("PDF renderer returned an invalid document")
    return result
