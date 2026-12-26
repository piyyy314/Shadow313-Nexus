# ShiatoAli Forensic Case Reports

## Export endpoint

`GET /api/shiatoali/cases/{case_id}/forensic-report?format=pdf`

The endpoint requires the ShiatoAli API key. Supported formats:

- `format=pdf` — PDF attachment rendered through the optional WeasyPrint dependency.
- `format=html` — self-contained HTML attachment; does not require a PDF renderer.

Install PDF support with:

```bash
pip install 'shadow313-nexus[reports]'
```

## Report contents

The report includes case metadata, a root-cause assessment when the event count is within the analysis limit, ranked candidates and their reasons, an observed event timeline, time-ordered entity relationships, alternative hypotheses, case-linked event and alert inventories, record hashes, the manifest digest, and explicit analysis limitations. Shared entity values are omitted from the relationship table to reduce unnecessary disclosure.

Raw event payloads are deliberately omitted from the human-readable report. All dynamic values are HTML-escaped. The evidence manifest remains the authoritative machine-verifiable inventory.

## Audit and integrity

Every successful export writes a `forensic_report_exported` case activity entry containing:

- Authenticated actor and export timestamp.
- Output format and evidence count.
- Evidence-manifest SHA-256 digest.
- Rendered report SHA-256 digest.

The response also includes `X-Shadow313-Manifest-SHA256` and `X-Shadow313-Report-SHA256` headers. When signing is configured, it includes `X-Shadow313-Signature-Status: signed` and `X-Shadow313-Signing-Key-ID`; unsigned exports are explicitly marked `unsigned`. The Cloudflare Pages gateway forwards and exposes these headers to browser clients.

SHA-256 detects later changes relative to the recorded digest. It does not prove authorship, source authenticity, or immutability. The PDF/HTML report document itself is not digitally signed. When Ed25519 signing is configured, the underlying machine-readable evidence manifest is signed; the report endpoint exposes its signature status and key ID, but does not embed the full manifest or signature. Retrieve the full signed manifest separately from the case evidence-manifest endpoint and verify it against a separately trusted public key. Stronger chain-of-custody requires managed signing keys, trusted timestamps, immutable retention, and tenant-aware authorization.

## Operational constraints

- The underlying evidence manifest is limited to 2,000 records.
- Root-cause analysis is bounded independently; when it cannot run, the report still exports the evidence and states why the assessment was skipped.
- The current ShiatoAli API-key model is not a substitute for production multi-tenant role-based authorization.
