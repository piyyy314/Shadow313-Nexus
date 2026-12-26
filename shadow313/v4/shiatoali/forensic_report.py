"""Safe HTML/PDF rendering for ShiatoAli forensic case reports."""

from __future__ import annotations

from html import escape
from typing import Any


def _value(value: Any, limit: int = 2048) -> str:
    return escape(str(value or "")[:limit], quote=True)


def render_case_report_html(
    case: dict[str, Any],
    manifest: dict[str, Any],
    assessment: dict[str, Any],
) -> str:
    """Render an HTML report with escaped values and no raw event payloads."""
    event_rows = []
    for event in manifest.get("events", []):
        event_rows.append(
            "<tr>"
            f"<td>{_value(event.get('event_id'))}</td>"
            f"<td>{_value(event.get('timestamp'))}</td>"
            f"<td>{_value(event.get('host'))}</td>"
            f"<td>{_value(event.get('event_type'))}</td>"
            f"<td>{_value(event.get('severity'))}</td>"
            f"<td>{_value(event.get('message_sha256'))}</td>"
            "</tr>"
        )

    alert_rows = []
    for alert in manifest.get("alerts", []):
        alert_rows.append(
            "<tr>"
            f"<td>{_value(alert.get('alert_id'))}</td>"
            f"<td>{_value(alert.get('rule_id'))}</td>"
            f"<td>{_value(alert.get('severity'))}</td>"
            f"<td>{_value(alert.get('title'))}</td>"
            "</tr>"
        )

    limitations = "".join(
        f"<li>{_value(item)}</li>" for item in assessment.get("limitations", [])
    )
    candidates = "".join(
        f"<li>{_value(item)}</li>" for item in assessment.get("candidates", [])
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ShiatoAli Forensic Case Report — {_value(case.get("case_id"))}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #172033; }}
h1, h2 {{ color: #102a43; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; }}
th, td {{ border: 1px solid #ccd5df; padding: .5rem; text-align: left; overflow-wrap: anywhere; }}
th {{ background: #edf2f7; }}
.digest {{ font-family: monospace; overflow-wrap: anywhere; }}
.notice {{ border-left: 4px solid #52667a; padding: .75rem; background: #f5f7fa; }}
</style>
</head>
<body>
<h1>ShiatoAli Forensic Case Report</h1>
<p><strong>Case:</strong> {_value(case.get("case_id"))}</p>
<p><strong>Title:</strong> {_value(case.get("title"))}</p>
<p><strong>Status:</strong> {_value(case.get("status"))}</p>
<p><strong>Priority:</strong> {_value(case.get("priority"))}</p>
<p><strong>Generated:</strong> {_value(manifest.get("generated_at"))}</p>
<section class="notice">
<strong>Assessment status:</strong> {_value(assessment.get("status"))}
<p>{_value(assessment.get("assessment"))}</p>
</section>
<h2>Evidence Events</h2>
<table>
<thead><tr>
<th>Event ID</th><th>Timestamp</th><th>Host</th><th>Type</th>
<th>Severity</th><th>Message SHA-256</th>
</tr></thead>
<tbody>{''.join(event_rows)}</tbody>
</table>
<h2>Associated Alerts</h2>
<table>
<thead><tr><th>Alert ID</th><th>Rule ID</th><th>Severity</th><th>Title</th></tr></thead>
<tbody>{''.join(alert_rows)}</tbody>
</table>
<h2>Candidate Findings</h2>
<ul>{candidates}</ul>
<h2>Limitations</h2>
<ul>{limitations}</ul>
<p class="digest"><strong>Manifest SHA-256:</strong> {_value(manifest.get("manifest_sha256"))}</p>
<p>This report is an evidence summary, not an attribution or proof of causation.</p>
</body>
</html>"""


def render_case_report_pdf(html_document: str) -> bytes:
    """Render PDF using the optional WeasyPrint dependency."""
    try:
        from weasyprint import HTML
    except ImportError as exc:
        raise RuntimeError(
            "PDF export requires the optional dependency: pip install weasyprint"
        ) from exc
    return HTML(string=html_document).write_pdf()
