# Secret fixture approvals

This file documents the exact line-fingerprint approvals in `secret-fixtures.json`. Approvals are path- and line-content-specific; changing a line invalidates its fingerprint and returns it to review. No directory, key prefix, value-length, or broad placeholder exemption is used.

| Path | Line | Exact reviewed content | Rationale |
|---|---:|---|---|
| `infra/hetzner/create_vps.sh` | 7 | Commented usage example: `export HETZNER_API_TOKEN="your-token-here"` | Documentation placeholder only; it is not a credential and is not executed. Hetzner source is intentionally left unchanged. |
| `infra/hetzner/create_vps.sh` | 30 | `AUTH="Authorization: Bearer ${HETZNER_API_TOKEN}"` | Header is constructed from the externally supplied environment variable; no literal token is embedded. Hetzner source is intentionally left unchanged. |

The two CI workflow test keys are generated at runtime with `openssl rand -hex 32`; they are not committed credentials. The secret-scanner unit test constructs synthetic assignment text from split string fragments so the repository audit does not mistake the test source itself for a stored credential.
