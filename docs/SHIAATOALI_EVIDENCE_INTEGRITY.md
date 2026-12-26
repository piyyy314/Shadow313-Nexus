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

SHA-256 detects changes relative to the manifest. It does **not** prove who created the manifest, prove that the source telemetry was truthful, or prevent an attacker with write access from replacing both the evidence and its manifest. Signing is optional and disabled unless explicitly configured. Unsigned manifests are not a WORM archive.

For stronger chain-of-custody guarantees, deploy signed manifests using a managed KMS/HSM signing key, immutable object storage with retention lock, trusted timestamping, access logging, and key-rotation/revocation procedures. Keep signing private keys outside the application database and never expose them to analysts or API clients.

The export endpoint records the manifest digest in the case activity log. This audit record documents the export operation but is not itself a cryptographic signature.


## Optional Ed25519 signing

For deployments that require signed exports, configure a 32-byte raw Ed25519 private key encoded as Base64 in the secret `SHIAATOALI_EVIDENCE_SIGNING_KEY`. Set `SHIAATOALI_EVIDENCE_SIGNING_KEY_ID` to a stable, non-secret key-version identifier. Set `SHIAATOALI_EVIDENCE_SIGNING_REQUIRED=true` to make evidence-manifest and forensic-report exports fail closed with HTTP 503 when signing is not configured or the key cannot be loaded.

Signed manifests include the Ed25519 algorithm, signature, public key, and key ID. The public key is included for offline verification, but inclusion alone does not establish trust. Verifiers must pin or otherwise trust the key independently and call `verify_evidence_manifest(manifest, trusted_public_key=trusted_raw_public_key, require_signature=True)`. Maintain a trusted key registry and explicit key-rotation/revocation policy outside the exported manifest.

The deployment must install the `security` extra (which includes `cryptography`). Keep private key material in the deployment secret manager or use a KMS/HSM signing service. Never commit the key or store it in the SOC database. The environment-key adapter is a controlled deployment integration; higher-assurance environments should use a non-exportable managed signing key.
