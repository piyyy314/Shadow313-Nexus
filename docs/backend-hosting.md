# Hosting the Shadow313 NEXUS FastAPI backend

The production architecture separates the public site, edge gateway, application API, and durable SOC database:

- **GitHub** is the source-control, review, and CI system.
- **Cloudflare DNS and Pages** serve the public website and the /api/* edge gateway.
- **FastAPI** runs as a separate container service on a host that supports persistent application deployment, HTTPS, secret bindings, health checks, and controlled outbound access.
- **PostgreSQL** is the recommended shared production store for ShiatoAli. SQLite remains suitable for local development or a single-instance deployment with a durable encrypted volume.

The backend hosting provider has not been selected or provisioned. Hetzner is not the current deployment target. Do not create DNS records, deploy a service, or configure production credentials until a provider and recovery plan are approved.

## 1. Container and process

The repository Dockerfile has a nexus target containing FastAPI, Uvicorn, SQLAlchemy, Psycopg, and Alembic. Build that target from a reviewed commit:

~~~sh
docker build --target nexus -t shadow313-nexus-api:<reviewed-version> .
~~~

Run the application factory with the platform's assigned port:

~~~sh
uvicorn shadow313.api:create_app --factory --host 0.0.0.0 --port "${PORT:-8313}"
~~~

Use a non-root runtime, TLS termination, a health check against /health, and a process manager/orchestrator that restarts unhealthy containers. Keep the database private; do not expose PostgreSQL, Docker sockets, or internal dashboards to the public internet.

## 2. Required FastAPI environment

| Variable | Requirement | Purpose |
|---|---|---|
| SHADOW313_ENV | production | Enables production security defaults. |
| SHADOW313_API_KEY | Random secret, at least 32 characters | Authenticates protected FastAPI routes. |
| SHIAATOALI_DATABASE_URL | Recommended for shared production | PostgreSQL URL using postgresql+psycopg://. |
| SHIAATOALI_DB_PATH | Only for SQLite deployments | Database file path on a durable volume; parent directory must be private. |
| SHADOW313_AI_BACKEND | Explicitly configure | Use disabled until an AI provider is configured; do not assume the container can reach a laptop's Ollama instance. |
| SHADOW313_AI_MODEL | When AI is enabled | Model identifier supported by the selected provider. |
| SHADOW313_AI_ENDPOINT | When AI is enabled | HTTPS provider endpoint reachable from the backend host. |

Generate secrets in a trusted environment and store them only in the backend provider's secret manager. Never commit or print them:

~~~sh
python -c "import secrets; print(secrets.token_urlsafe(48))"
~~~

For an external AI gateway, configure its endpoint and provider credential as server-side secrets. For a local Ollama deployment, keep Ollama on a private network accessible to the backend; a public FastAPI host cannot reach the developer laptop through localhost or host.docker.internal.

## 3. ShiatoAli database and migrations

For shared production use, provision managed PostgreSQL with private networking, encrypted storage, automated backups, point-in-time recovery where available, and tested restore procedures.

Set SHIAATOALI_DATABASE_URL on the FastAPI host. The value must use the postgresql+psycopg:// driver. From the reviewed repository root, apply the versioned schema before starting the API:

~~~sh
alembic -c alembic-shiatoali.ini upgrade head
~~~

The migration runner reads SHIAATOALI_DATABASE_URL directly. Run migrations as a controlled release step, not concurrently in every API replica. The PostgreSQL integration suite in tests/integration/test_shiatoali_postgres.py is the reference verification path.

If SQLite is selected for a single-instance deployment, set SHIAATOALI_DB_PATH to a mounted persistent path, restrict the parent directory to mode 0700, and confirm that restarts and backups preserve the database. Do not use an ephemeral container filesystem.

## 4. Configure the Cloudflare Pages gateway

After the backend has a stable HTTPS origin and its health checks pass, configure the following values as **server-side Cloudflare Pages environment bindings**. Configure production and preview environments separately.

| Pages variable | Value |
|---|---|
| SHADOW313_BACKEND_URL | Root HTTPS origin of FastAPI; no path, credentials, query, or fragment. |
| SHADOW313_BACKEND_API_KEY | Same secret as FastAPI's SHADOW313_API_KEY. |
| SHADOW313_CLIENT_API_KEY | Separate random key for approved API clients; recommended. |

Clients send SHADOW313_CLIENT_API_KEY in the X-API-Key header. The Pages Function validates that key, discards the incoming credential, and injects SHADOW313_BACKEND_API_KEY for FastAPI. If the separate client key is omitted, the backend key remains the compatibility client key. Never put the backend key in browser code, HTML, static build variables, or public configuration.

The gateway applies a strict method/path allowlist, HTTPS-only upstream validation, a 1 MiB request cap, a 2 MiB response cap, a 15-second timeout, and redirect rejection. It does not make an unconfigured backend appear operational.

See [the Cloudflare Pages to FastAPI gateway runbook](./deployment/cloudflare-pages-fastapi-proxy.md) for exact API behavior and acceptance tests.

## 5. End-to-end acceptance

Before promoting a backend deployment:

1. Verify GET /health directly against the FastAPI origin.
2. Verify GET /api/status reports status: operational.
3. Confirm protected routes reject missing and incorrect API keys.
4. Confirm /api/health and /api/status through the Pages domain report the actual backend state.
5. Confirm the Pages gateway injects only the server-side backend key and never forwards cookies or caller Authorization headers.
6. Ingest a test event through /api/shiatoali/events, read it back, verify generated alerts, create/update a case, and confirm persistence after an API restart.
7. Test database backup restoration, TLS renewal, timeout behavior, oversized payload rejection, and logs for accidental secret disclosure.
8. Confirm the preview and production deployments use their intended independent backend origins and keys.

A healthy website or Pages Function is not proof that FastAPI, PostgreSQL, AI inference, event ingestion, or case management is online. Each must be independently deployed and verified.
