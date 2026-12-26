# Ruff's S101 rule is intentionally disabled for pytest assertions.
# ruff: noqa: S101
from __future__ import annotations

import hashlib
import sys
from types import SimpleNamespace

from shadow313.v4.shiatoali.evidence_manifest import build_evidence_manifest
from shadow313.v4.shiatoali.forensic_report import (
    render_case_report_html,
    render_case_report_pdf,
)


def test_report_html_escapes_untrusted_values_and_omits_raw_payloads():
    case = {
        "case_id": "case-html",
        "title": "<script>alert('xss')</script>",
        "status": "investigating",
        "priority": "high",
    }
    events = [
        {
            "event_id": "evt-html",
            "timestamp": "2026-12-26T10:00:00+00:00",
            "host": "<img src=x onerror=alert(1)>",
            "event_type": "process_creation",
            "severity": "high",
            "message": "sensitive raw command text",
        }
    ]
    alerts = [
        {
            "alert_id": "alert-html",
            "event_id": "evt-html",
            "rule_id": "<svg onload=alert(1)>",
            "severity": "high",
            "title": "<script>bad()</script>",
        }
    ]
    manifest = build_evidence_manifest(
        {"case_id": case["case_id"]},
        events,
        alerts,
        generated_at="2026-12-26T10:05:00Z",
    )
    html = render_case_report_html(
        case,
        manifest,
        {
            "status": "requires_analyst_review",
            "assessment": "Review candidate only; no attribution.",
            "candidates": [
                {
                    "rank": 1,
                    "event_id": "evt-html",
                    "host": "endpoint-1",
                    "event_type": "process_creation",
                    "ranking_score": 25,
                    "reasons": ["<script>reason()</script>"],
                }
            ],
            "timeline": [
                {
                    "event_id": "evt-html",
                    "observed_at": "2026-12-26T10:00:00+00:00",
                    "host": "endpoint-1",
                    "event_type": "process_creation",
                    "severity": "high",
                    "linked_alert_count": 1,
                }
            ],
            "relationships": [
                {
                    "from_event_id": "evt-html",
                    "to_event_id": "evt-next",
                    "relationship": "shared_host",
                    "shared_entity_type": "host",
                    "shared_entity_value": "private-host-value",
                    "time_delta_seconds": 30,
                }
            ],
            "alternative_hypotheses": ["<svg>alternative()</svg>"],
            "limitations": ["Correlation is not causation."],
        },
    )

    assert "Observed Event Timeline" in html
    assert "Correlated Entity Relationships" in html
    assert "private-host-value" not in html
    assert "&lt;script&gt;reason()" in html
    assert "&lt;svg&gt;alternative()" in html
    assert "&lt;script&gt;" in html
    assert "&lt;img" in html
    assert "&lt;svg" in html
    assert "<script>" not in html
    assert "sensitive raw command text" not in html
    assert "This report document is not digitally signed." in html
    assert "The machine-readable evidence manifest is unsigned" in html
    assert manifest["manifest_sha256"] in html


def test_pdf_renderer_uses_optional_weasyprint_dependency(monkeypatch):
    class FakeHTML:
        def __init__(self, string):
            assert "<!doctype html>" in string.lower()

        def write_pdf(self):
            return b"%PDF-1.7\nfixture\n"

    monkeypatch.setitem(sys.modules, "weasyprint", SimpleNamespace(HTML=FakeHTML))
    pdf = render_case_report_pdf("<!doctype html><html></html>")
    assert pdf.startswith(b"%PDF-")


def test_forensic_report_api_is_authenticated_and_audited(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from shadow313.api.server import create_app
    from shadow313.v4.shiatoali.service import EventInput, ShiatoAliStore

    database = tmp_path / "forensic-report.sqlite3"
    monkeypatch.setenv("SHIAATOALI_DB_PATH", str(database))
    store = ShiatoAliStore(database)
    ingested = store.ingest(
        EventInput(
            source="windows",
            host="report-endpoint",
            event_type="process_creation",
            message="powershell.exe -EncodedCommand AAAA",
            severity="high",
            timestamp="2026-12-26T10:00:00+00:00",
            event_id="forensic-report-event",
        )
    )
    case = store.create_case(
        title="<script>forensic test</script>",
        alert_id=ingested["alerts_created"][0]["alert_id"],
        created_by="test-analyst",
    )
    client = TestClient(create_app(api_key="forensic-report-test-key"))
    endpoint = f"/api/shiatoali/cases/{case['case_id']}/forensic-report"

    denied = client.get(endpoint, params={"format": "html"})
    assert denied.status_code == 401

    html_response = client.get(
        endpoint,
        params={"format": "html"},
        headers={"x-api-key": "forensic-report-test-key"},
    )
    assert html_response.status_code == 200
    assert html_response.headers["content-type"].startswith("text/html")
    assert "&lt;script&gt;" in html_response.text
    assert "<script>" not in html_response.text
    assert html_response.headers["x-content-type-options"] == "nosniff"
    assert html_response.headers["cache-control"] == "no-store"
    assert html_response.headers["referrer-policy"] == "no-referrer"
    assert "X-Shadow313-Report-SHA256" in html_response.headers[
        "access-control-expose-headers"
    ]
    assert html_response.headers["x-shadow313-audit-status"] == "recorded"
    assert html_response.headers["x-shadow313-signature-status"] == "unsigned"
    assert html_response.headers["x-shadow313-signing-key-id"] == ""
    html_digest = hashlib.sha256(html_response.content).hexdigest()
    assert html_response.headers["x-shadow313-report-sha256"] == html_digest

    monkeypatch.setitem(sys.modules, "weasyprint", None)
    unavailable_pdf = client.get(
        endpoint,
        params={"format": "pdf"},
        headers={"x-api-key": "forensic-report-test-key"},
    )
    assert unavailable_pdf.status_code == 503

    class FakeHTML:
        def __init__(self, string):
            self.string = string

        def write_pdf(self):
            return b"%PDF-1.7\nforensic report fixture\n"

    monkeypatch.setitem(sys.modules, "weasyprint", SimpleNamespace(HTML=FakeHTML))
    pdf_response = client.get(
        endpoint,
        params={"format": "pdf"},
        headers={"x-api-key": "forensic-report-test-key"},
    )
    assert pdf_response.status_code == 200
    assert pdf_response.headers["content-type"] == "application/pdf"
    assert pdf_response.content.startswith(b"%PDF-")
    pdf_digest = hashlib.sha256(pdf_response.content).hexdigest()
    assert pdf_response.headers["x-shadow313-report-sha256"] == pdf_digest

    audited_case = store.get_case(case["case_id"])
    exports = [
        item
        for item in audited_case["activity"]
        if item["action"] == "forensic_report_exported"
    ]
    assert len(exports) == 2
    assert html_digest in exports[0]["details"]
    assert pdf_digest in exports[1]["details"]
