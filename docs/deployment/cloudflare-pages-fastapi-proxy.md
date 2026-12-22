# Cloudflare Pages → FastAPI gateway

The public site and edge gateway run on Cloudflare Pages. The Python FastAPI service is a separate deployment. The Pages Function at `functions/api/[[path]].js` proxies only the explicitly allowlisted API routes.

**Current state:** this code does not deploy FastAPI or provision a database. Until the Pages environment is configured and a reachable FastAPI service is deployed, `/api/health` reports the edge gateway as online with `backend_connected: false`, `/api/status` reports static-only mode, and protected API routes return HTTP 503.

## Required server-side configuration

Configure these values in the Cloudflare Pages project's production environment. Configure preview values separately if preview deployments should connect to a non-production backend.

| Variable | Required | Purpose |
|---|---:|---|
| `SHADOW313_BACKEND_URL` | Yes | Root HTTPS origin of the FastAPI service, e.g. `https://api.example.net`. Do not include a path, credentials, query, or fragment. |
| `SHADOW313_BACKEND_API_KEY` | Yes | Random secret of at least 32 characters. Must match the FastAPI service's `SHADOW313_API_KEY`. |
| `SHADOW313_CLIENT_API_KEY` | Recommended | Separate random secret of at least 32 characters presented by approved API clients in `X-API-Key`. If omitted, the backend key is also used as the client key for compatibility. |

On the FastAPI host, set `SHADOW313_API_KEY` to the same value as `SHADOW313_BACKEND_API_KEY`, and set `SHADOW313_ENV=production`. Keep both keys in server-side secret stores. Never put either value in HTML, JavaScript bundles, public repository files, build arguments, or client-side environment variables.

If a distinct client key is configured, clients present `SHADOW313_CLIENT_API_KEY`; the Pages Function validates it and replaces it with the server-side backend key before forwarding. The backend key is never copied from the incoming request.

## Gateway controls

- HTTPS-only backend origin; invalid configuration fails closed.
- Explicit method/path allowlist; unknown paths return 404 and unsupported methods return 405.
- Public health/status routes; protected API routes require a valid client key.
- Server-side backend key injection; incoming cookies and Authorization headers are not forwarded.
- 1 MiB request-body and 2 MiB response-body limits.
- 15-second upstream timeout; redirects are rejected rather than followed.
- Only content type, allow, and retry-after response headers are relayed; responses are not cached.
- Upstream error bodies are not exposed when the gateway itself fails.

The gateway is not an identity provider or per-user authorization layer. A shared client API key identifies an authorized integration, not an individual analyst. Use application-level user identity and authorization before exposing analyst-specific operations.

## Deployment and verification sequence

1. Deploy FastAPI to a host with HTTPS, health checks, secret management, and persistent storage.
2. Provision managed PostgreSQL (recommended) or a durable encrypted volume. Configure `SHIAATOALI_DATABASE_URL` on the FastAPI host and run the ShiatoAli Alembic migration before accepting ingestion.
3. Set the server-side variables above in Cloudflare Pages. Do not place credentials in GitHub Actions logs or commit them to the repository.
4. Deploy a preview first. Verify `GET /api/health`, `GET /api/status`, unauthenticated rejection, authenticated read/write routes, body limits, timeout behavior, and that the backend sees only the server-side API key.
5. Verify an event can be ingested, read back, converted into an alert, and associated with a case. Confirm persistence after a backend restart.
6. Promote only after the integration and security checks pass.

## API behavior

- `GET /api/health`: gateway health; when configured, checks the FastAPI `/health` endpoint.
- `GET /api/status`: relays FastAPI `/api/status` and marks whether the backend reports itself operational.
- Allowlisted API routes: proxied to the same path and query string on FastAPI.
- Known route without a backend: HTTP 503 with a static-only status.
- Unknown route: HTTP 404.
- Wrong method: HTTP 405 with an `Allow` header.

The Cloudflare Pages Function is edge transport and access control only. It does not replace the FastAPI application, ShiatoAli storage, or analyst identity model.
