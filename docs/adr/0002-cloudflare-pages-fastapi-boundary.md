# ADR 0002: Cloudflare Pages and FastAPI hosting boundary

- **Status:** Accepted
- **Date:** 2026-12-22
- **Supersedes:** The active hosting topology in ADR 0001; ADR 0001 remains unchanged as a historical decision record.

## Context

The NEXUS public website has moved to Cloudflare Pages. Both Cloudflare DNS zones and all four apex/www Pages custom domains were confirmed active by provider API read-back. The Python FastAPI application and its persistent SOC data stores are not deployed as a hosted production service.

The repository previously contained a Vercel-specific Node gateway and routing configuration. Those artifacts are retired from the active hosting design. Historical audit records retain references to the earlier provider where needed to preserve evidence.

## Decision

1. GitHub is the canonical source-control, review, and CI system.
2. Cloudflare DNS is authoritative for shadow313.com and shadow313.dev.
3. Cloudflare Pages is the canonical public website host and runs the allowlisted edge API function at functions/api/[[path]].js.
4. The Pages Function proxies only explicitly allowlisted methods and paths to a separate FastAPI origin. It must fail closed when the backend is absent or misconfigured.
5. FastAPI is the authoritative application/API boundary. Its hosting provider remains unselected until deployment, database, worker, storage, security, and operating-cost requirements are reviewed.
6. Managed PostgreSQL is the recommended shared production store for ShiatoAli. SQLite remains suitable for local development or a single-instance deployment with durable encrypted storage.
7. Pages uses server-side SHADOW313_BACKEND_URL, SHADOW313_BACKEND_API_KEY, and (recommended) SHADOW313_CLIENT_API_KEY bindings. The backend key must match FastAPI's SHADOW313_API_KEY. Browser code must never receive the backend credential.
8. AI inference is independently configured. A hosted FastAPI service must not assume that a developer laptop's local Ollama endpoint is reachable.
9. Retiring repository code does not disconnect an external provider account, revoke old provider credentials, or remove a GitHub App integration. Those account-level actions require separate verification and authorization.

## Consequences

- A successful Pages deployment proves only the public site and edge function are deployed; it does not prove FastAPI, PostgreSQL, AI inference, event ingestion, alerts, or case management are operational.
- Without SHADOW313_BACKEND_URL and server-side keys, health/status must report backend_connected=false and protected API routes must return HTTP 503.
- Backend releases require TLS, authentication, migration, persistence, backup/restore, and end-to-end acceptance checks.
- Preview and production environments must use separate backend origins and credentials.
- Historical ADRs, audit reports, and compliance records are not rewritten to erase facts about the former hosting topology.
