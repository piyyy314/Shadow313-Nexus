# ShiatoAli Evidence Integrity Manifest

## Purpose

The evidence manifest creates a portable, verifiable inventory of the events and alerts explicitly linked to a ShiatoAli case. It is intended to support forensic handoff, repeatable analysis, and integrity checks after export.

## Export API

`GET /api/shiatoali/cases/{case_id}/evidence-manifest`

The endpoint requires the configured ShiatoAli API key. It returns:

- Case identifier and manifest schema version.
- Export timestamp in UTC.
- Event and alert records linked to the selected case.
- A SHA-256 digest for each canonicalized evidence record.
- A top-level SHA-256 digest over the case identifier, export timestamp, and ordered evidence identities and hashes.
- An audit activity record containing the manifest digest, evidence count, authenticated actor, and export time.

Exports are bounded to 2,000 evidence records. Duplicate event or alert identifiers, malformed records, and non-finite JSON values are rejected.

## Offline verification

Use `verify_evidence_manifest(manifest)` from `shadow313.v4.shiatoali.evidence_manifest` to recompute each record digest and the manifest digest. Verification reports mismatches rather than silently accepting altered evidence.

## Integrity limitations

SHA-256 detects changes relative to the manifest. It does **not** prove who created the manifest, prove that the source telemetry was truthful, or prevent an attacker with write access from replacing both the evidence and its manifest. The current implementation is not digitally signed and is not a WORM archive.

For stronger chain-of-custody guarantees, deploy signed manifests using a managed KMS/HSM signing key, immutable object storage with retention lock, trusted timestamping, access logging, and key-rotation/revocation procedures. Keep signing private keys outside the application database and never expose them to analysts or API clients.

The export endpoint records the manifest digest in the case activity log. This audit record documents the export operation but is not itself a cryptographic signature.
