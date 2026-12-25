# Shadow313 NEXUS backend hosting and connection plan

## Current deployment boundary

- Cloudflare manages DNS for `shadow313.com` and `shadow313.dev`.
- Cloudflare Pages serves the public site from the `Shadow313-Nexus` repository.
- The Pages Function at `functions/api/[[path]].js` is the public `/api/*` gateway.
- The Python FastAPI service is **not currently deployed or connected**.
- No backend hosting provider has been selected or provisioned. The earlier a future backend provider plan is deferred; do not provision a future backend provider. Railway and Render are not approved by the existing project decision. Do not create a new provider, DNS record, paid resource, or production secret without an explicit selection.
- The approved website architecture is Cloudflare Pages with Cloudflare DNS; no alternative website host is approved.

The website being online does not mean the FastAPI backend, ShiatoAli ingestion, AI inference, scan workers, or PostgreSQL are online. The Pages Function reports static-only status until a backend is configured.

## 1. Backend service requirements

The selected host must support:

- A long-running Python 3.11+ service with outbound HTTPS and a stable HTTPS origin.
- A supported deployment method for the repository's Python package and dependencies.
- Persistent storage appropriate for ShiatoAli. SQLite is useful for local/single-instance use; a hosted multi-instance deployment should use a managed PostgreSQL service and verify migrations, connection pooling, backup, and restore.
- Server-side secret management, logs without credentials, health monitoring, backups, and TLS.
- Network controls that prevent public access to PostgreSQL and internal administration ports.

The provider decision remains pending. Do not assume a Microsoft 365 or Google Workspace subscription includes an appropriate Python application runtime or managed PostgreSQL.

## 2. Run and secure FastAPI

From a reviewed repository checkout:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[full,postgres]"
```

Run the integrated API factory through the package entry point:

```sh
python -m shadow313.api.server --host 127.0.0.1 --port 8313
```

Place it behind a TLS reverse proxy or the selected host's HTTPS ingress. Use a dedicated unprivileged service identity. Do not expose the database, Docker socket, or internal dashboards publicly.

Required backend environment:

| Variable | Purpose |
| --- | --- |
| `SHADOW313_ENV` | `production` |
| `SHADOW313_API_KEY` | Unique random service key, at least 32 characters |
| `SHADOW313_AI_BACKEND` | Explicitly select `ollama`, `gateway`, `openai`, or `disabled` |
| `SHADOW313_AI_MODEL` | Model identifier supported by the selected provider |
| `SHADOW313_AI_ENDPOINT` | Optional provider endpoint reachable from the backend; `gateway`/`openai` endpoints must use HTTPS (plain HTTP is accepted only for the local `ollama` backend) |
| `SHIAATOALI_DATABASE_URL` | PostgreSQL SQLAlchemy URL (`postgresql+psycopg://...`); required for shared persistent SOC storage |
| `SHIAATOALI_DB_PATH` | Optional local SQLite path; use for local/single-instance development, not shared multi-instance production |

Generate credentials locally, for example:

```sh
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Store them only in the host's secret manager or protected environment. Never commit them or place them in browser code.

Before starting a shared PostgreSQL deployment, apply the checked-in schema using a migration-capable deployment step:

```sh
alembic -c alembic-shiatoali.ini upgrade head
```

The API selects PostgreSQL when `SHIAATOALI_DATABASE_URL` is set and refuses to start if the required schema is missing. CI already exercises the adapter against an ephemeral PostgreSQL service and runs the migration; that validates the code path, not a hosted production database or its backups.

Acceptance checks from a trusted host:

- `GET /health` returns HTTP 200 and `{"status":"ok"}`.
- `GET /api/status` returns HTTP 200 and describes the API service.
- Protected routes reject missing and incorrect `X-API-Key` values.
- Backend logs, traces, and error messages contain no API keys or authorization headers.
- Persistent data survives a process restart and a tested backup restore.

## 3. Configure the Cloudflare Pages gateway

After the backend has a stable HTTPS origin and passes its direct acceptance checks, configure these as **Cloudflare Pages environment secrets**, not public build variables:

| Pages secret | Value |
| --- | --- |
| `SHADOW313_BACKEND_URL` | HTTPS origin only, e.g. `https://api.example-host.tld`; no path, credentials, query, or fragment |
| `SHADOW313_BACKEND_API_KEY` | Same value as the backend's `SHADOW313_API_KEY` |
| `SHADOW313_CLIENT_API_KEY` | A separate client key supplied only to authorized operators |

The Pages Function authenticates protected callers with `SHADOW313_CLIENT_API_KEY`, then injects `SHADOW313_BACKEND_API_KEY` as `X-API-Key` to FastAPI. The backend service key is never sent to the browser. The two keys must be distinct and at least 32 characters.

The gateway also enforces an explicit API method/path allowlist, HTTPS-only backend origins, redirect rejection, JSON-only proxying, a 1 MiB request cap, a 2 MiB response cap, a 15-second timeout, and exact CORS origins for the four Shadow313 website hostnames. Do not broaden the allowlist without matching FastAPI routes and tests.

Keep Pages Preview and Production secrets separate. Do not configure Production secrets until the selected backend and its TLS, authentication, persistence, monitoring, and restore procedures have passed acceptance checks.

## 4. ShiatoAli and data persistence

ShiatoAli routes are part of the FastAPI service under `/api/shiatoali`. The current router supports authenticated event ingestion and listing, alert listing, and case creation, listing, retrieval, and updates. The Pages Function forwards only those concrete routes.

Before calling the hosted SOC service production-ready:

1. Select and configure durable database storage appropriate to the host.
2. Verify schema migration and idempotent event ingestion.
3. Verify alert generation, case lifecycle, activity history, and API-key enforcement.
4. Test restart recovery, concurrent requests, backups, and restore.
5. Confirm dashboard metrics are sourced from real API responses rather than demo or simulated telemetry.

A connected API process alone does not prove that remote scan workers, AI inference, or optional integrations are configured.

## 5. End-to-end release gate

After a backend provider is explicitly selected and deployed:

1. Verify the backend `/health` and `/api/status` endpoints over HTTPS.
2. Configure the three Pages secrets in the intended environment.
3. Verify `/api/health` reports `backend_connected: true`.
4. Verify protected routes reject missing/wrong client keys and accept the correct client key.
5. Verify the backend receives only its own service key.
6. Exercise ShiatoAli event ingestion, alerts, and case workflows end to end.
7. Verify size limits, timeout handling, redirect rejection, CORS, rate limiting, logs, and backup restore.
8. Confirm Cloudflare production deployment and the public domains after review.

No provider provisioning, Cloudflare secret configuration, DNS change, or production deployment is authorized by this plan or by the gateway code PR alone.
