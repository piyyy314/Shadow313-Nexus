"""Safe HTML and optional PDF rendering for ShiatoAli forensic case reports."""

from __future__ import annotations

import html
from typing import Any


def _text(value: Any) -> str:
    """Escape untrusted evidence and case metadata for HTML text nodes."""
    if value is None:
        return "—"
    return html.escape(str(value), quote=True)


def render_case_report_html(
    case: dict[str, Any],
    manifest: dict[str, Any],
    assessment: dict[str, Any],
) -> str:
    """Render a self-contained report without exposing raw event payloads."""
    entries = manifest.get("entries", [])
    events = [
        item for item in entries if isinstance(item, dict) and item.get("record_type") == "event"
    ]
    alerts = [
        item for item in entries if isinstance(item, dict) and item.get("record_type") == "alert"
    ]

    event_rows: list[str] = []
    for entry in events:
        record = entry.get("record", {})
        event_rows.append(
            "<tr>"
            f"<td>{_text(entry.get('record_id'))}</td>"
            f"<td>{_text(record.get('timestamp'))}</td>"
            f"<td>{_text(record.get('host'))}</td>"
            f"<td>{_text(record.get('event_type'))}</td>"
            f"<td>{_text(record.get('severity'))}</td>"
            f"<td><code>{_text(entry.get('sha256'))}</code></td>"
            "</tr>"
        )

    alert_rows: list[str] = []
    for entry in alerts:
        record = entry.get("record", {})
        alert_rows.append(
            "<tr>"
            f"<td>{_text(entry.get('record_id'))}</td>"
            f"<td>{_text(record.get('event_id'))}</td>"
            f"<td>{_text(record.get('rule_id'))}</td>"
            f"<td>{_text(record.get('severity'))}</td>"
            f"<td>{_text(record.get('title'))}</td>"
            f"<td><code>{_text(entry.get('sha256'))}</code></td>"
            "</tr>"
        )

    candidates = assessment.get("candidates", [])
    candidate_rows: list[str] = []
    for candidate in candidates[:10]:
        reasons = candidate.get("reasons", [])
        reason_text = "; ".join(str(item) for item in reasons) if isinstance(reasons, list) else ""
        candidate_rows.append(
            "<tr>"
            f"<td>{_text(candidate.get('rank'))}</td>"
            f"<td>{_text(candidate.get('event_id'))}</td>"
            f"<td>{_text(candidate.get('host'))}</td>"
            f"<td>{_text(candidate.get('event_type'))}</td>"
            f"<td>{_text(candidate.get('ranking_score'))}</td>"
            f"<td>{_text(reason_text)}</td>"
            "<td>Unproven candidate</td>"
            "</tr>"
        )

    timeline_rows: list[str] = []
    for item in assessment.get("timeline", [])[:1000]:
        timeline_rows.append(
            "<tr>"
            f"<td>{_text(item.get('event_id'))}</td>"
            f"<td>{_text(item.get('observed_at'))}</td>"
            f"<td>{_text(item.get('host'))}</td>"
            f"<td>{_text(item.get('event_type'))}</td>"
            f"<td>{_text(item.get('severity'))}</td>"
            f"<td>{_text(item.get('linked_alert_count'))}</td>"
            "</tr>"
        )

    relationship_rows: list[str] = []
    for item in assessment.get("relationships", [])[:500]:
        relationship_rows.append(
            "<tr>"
            f"<td>{_text(item.get('from_event_id'))}</td>"
            f"<td>{_text(item.get('to_event_id'))}</td>"
            f"<td>{_text(item.get('relationship'))}</td>"
            f"<td>{_text(item.get('shared_entity_type'))}</td>"
            f"<td>{_text(item.get('time_delta_seconds'))}</td>"
            "<td>Association only; not causal proof</td>"
            "</tr>"
        )

    limitations = assessment.get("limitations", [])
    limitation_items = "".join(f"<li>{_text(item)}</li>" for item in limitations[:20])
    alternatives = assessment.get("alternative_hypotheses", [])
    alternative_items = "".join(f"<li>{_text(item)}</li>" for item in alternatives[:20])
    assessment_status = _text(assessment.get("status", "not_run"))
    assessment_text = _text(assessment.get("assessment", "Root-cause analysis was not run."))

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Shadow313 NEXUS Forensic Case Report</title>
<style>
@page {{ size: A4; margin: 16mm; }}
body {{ font-family: Arial, sans-serif; color: #172033; line-height: 1.45; }}
h1, h2 {{ color: #17365d; }}
h1 {{ border-bottom: 2px solid #315b86; padding-bottom: 8px; }}
h2 {{ margin-top: 26px; border-bottom: 1px solid #cbd5e1; padding-bottom: 5px; }}
.meta {{ background: #f1f5f9; padding: 12px; border-radius: 5px; }}
table {{ width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 9pt; }}
th {{ background: #e2e8f0; text-align: left; }}
th, td {{ border: 1px solid #cbd5e1; padding: 5px; overflow-wrap: anywhere; }}
code {{ font-size: 8pt; overflow-wrap: anywhere; }}
.notice {{ border-left: 4px solid #b45309; background: #fffbeb; padding: 10px; }}
footer {{ margin-top: 28px; font-size: 8pt; color: #475569; }}
</style>
</head>
<body>
<h1>Shadow313 NEXUS — Forensic Case Report</h1>
<div class="meta">
<p><strong>Case:</strong> {_text(case.get("title"))}</p>
<p><strong>Case ID:</strong> {_text(case.get("case_id"))}</p>
<p><strong>Status / Priority:</strong> {_text(case.get("status"))} /
{_text(case.get("priority"))}</p>
<p><strong>Created:</strong> {_text(case.get("created_at"))}</p>
<p><strong>Report generated:</strong> {_text(manifest.get("generated_at"))}</p>
<p><strong>Evidence records:</strong> {_text(manifest.get("evidence_count"))}</p>
<p><strong>Manifest SHA-256:</strong> <code>{_text(manifest.get("manifest_sha256"))}</code></p>
</div>

<h2>Executive Findings</h2>
<p><strong>Root-cause assessment status:</strong> {assessment_status}</p>
<p>{assessment_text}</p>
<div class="notice">
<strong>Attribution limitation:</strong> candidate rankings and time/entity relationships are
investigation aids. They are not proof of causation, attribution, or initial compromise.
</div>

<h2>Root-Cause Candidate Review</h2>
<table>
<thead><tr><th>Rank</th><th>Event ID</th><th>Host</th>
<th>Event Type</th><th>Ranking Points</th><th>Reasons</th><th>Assessment</th></tr></thead>
<tbody>
{''.join(candidate_rows) or '<tr><td colspan="7">No reviewable candidates.</td></tr>'}
</tbody>
</table>

<h2>Observed Event Timeline</h2>
<table>
<thead><tr><th>Event ID</th><th>Observed At</th><th>Host</th>
<th>Event Type</th><th>Severity</th><th>Linked Alerts</th></tr></thead>
<tbody>
{''.join(timeline_rows) or '<tr><td colspan="6">No timeline entries.</td></tr>'}
</tbody>
</table>

<h2>Correlated Entity Relationships</h2>
<table>
<thead><tr><th>From Event</th><th>To Event</th><th>Relationship</th>
<th>Entity Type</th><th>Delta Seconds</th><th>Interpretation</th></tr></thead>
<tbody>
{''.join(relationship_rows) or '<tr><td colspan="6">No correlated relationships.</td></tr>'}
</tbody>
</table>

<h2>Alternative Hypotheses</h2>
<ul>{alternative_items or '<li>No alternative hypotheses were supplied.</li>'}</ul>

<h2>Case-Linked Events</h2>
<table>
<thead><tr><th>Event ID</th><th>Timestamp</th><th>Host</th>
<th>Event Type</th><th>Severity</th><th>SHA-256</th></tr></thead>
<tbody>{''.join(event_rows) or '<tr><td colspan="6">No linked events.</td></tr>'}</tbody>
</table>

<h2>Case-Linked Alerts</h2>
<table>
<thead><tr><th>Alert ID</th><th>Event ID</th><th>Rule</th>
<th>Severity</th><th>Title</th><th>SHA-256</th></tr></thead>
<tbody>{''.join(alert_rows) or '<tr><td colspan="6">No linked alerts.</td></tr>'}</tbody>
</table>

<h2>Analysis Limitations</h2>
<ul>{limitation_items or '<li>No additional limitations were supplied.</li>'}</ul>

<h2>Evidence Integrity</h2>
<p>Each listed evidence record is hashed using SHA-256. The manifest digest binds the ordered
record identifiers and hashes to this case and export timestamp. Re-run the offline manifest
verifier to detect subsequent changes.</p>
<div class="notice">
This report document is not digitally signed. The machine-readable evidence manifest is
{_text("signed" if manifest.get("signature") else "unsigned")} by the configured Ed25519
key. Retrieve the full manifest from the case evidence-manifest endpoint and verify it
against a separately trusted public key. SHA-256 checks do not validate source telemetry
or prevent replacement of both evidence and manifest by an actor with write access.
Use trusted timestamps and immutable retention for stronger chain-of-custody controls.
<p><strong>Signing key ID:</strong> {_text(manifest.get("signing_key_id", "not configured"))}</p>
</div>
<footer>
Shadow313 NEXUS · ShiatoAli SOC · For authorized defensive investigation use.
Raw event payloads are intentionally omitted from this human-readable report.
</footer>
</body>
</html>"""


def render_case_report_pdf(html_document: str) -> bytes:
    """Render HTML to PDF using the optional reports dependency."""
    try:
        from weasyprint import HTML
    except ImportError as exc:
        raise RuntimeError(
            "PDF export requires the optional reports extra: pip install 'shadow313-nexus[reports]'"
        ) from exc

    output = HTML(string=html_document).write_pdf()
    if not isinstance(output, bytes) or not output.startswith(b"%PDF-"):
        raise RuntimeError("PDF renderer returned an invalid document")
    return output
