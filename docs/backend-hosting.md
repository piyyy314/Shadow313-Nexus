# Backend hosting boundary

**Current decision: local Docker Compose only; no remote backend provider selected.**

## Public website

Cloudflare Pages serves the allowlisted static website for
`shadow313.com`, `www.shadow313.com`, `shadow313.dev`, and
`www.shadow313.dev`. GitHub is the source-control and CI system. Vercel is
retired from the project deployment architecture.

The Pages Function in `functions/api/[[path]].js` is fail-closed and static-only.
It reports backend-dependent routes as unavailable. It does not proxy to
`localhost`, a developer laptop, or an unapproved third-party host.

## Local backend

The Python FastAPI service runs in Docker Compose as `shadow313-api` on
container port `8313`. It is not published directly to the host. Local Nginx
binds to loopback ports `80`, `443`, and `8080` and proxies approved paths
to the API.

- API health: `/health`
- Runtime status: `/api/status`
- ShiatoAli SOC: `/api/shiatoali/*`
- Local dashboard pages: `/docs/*`
- Local dashboard landing route: `/dashboard`

The local `/health` endpoint proxies to FastAPI. It must not return a static
200 when the API container is unavailable. The `/api/status` response
separates API process health from AI provider health.

## Start the local stack

The supported PowerShell launcher is:

```powershell
.\scripts\open-dashboard.ps1 -Dashboard shiatoali
```

Bash / WSL:

```bash
bash scripts/open-dashboard.sh shiatoali
```

These scripts preserve existing non-empty local secrets, generate missing
`SHADOW313_API_KEY` and `WEBUI_SECRET_KEY` values in the ignored `.env`
file, validate Compose, build the allowlisted local site, start services, and
wait for the local static-site health route; the dashboard reports API/AI state separately. They never print generated secrets and do
not delete Docker volumes.

The ShiatoAli console requires the operator to paste the local
`SHADOW313_API_KEY`. It does not persist that key in browser storage.

## Future hosted backend gate

A remote backend is not approved until a separate architecture decision
selects the provider and documents:

1. HTTPS origin and DNS ownership.
2. Authentication for every protected API route.
3. Server-side secret storage; no browser-exposed API key.
4. Request and response size limits, timeouts, redirect rejection, and
   rate-limits.
5. Persistent event storage, backup/restore, retention, and audit history.
6. Health/readiness probes and monitoring.
7. Deployment provenance, SBOM, vulnerability scanning, and rollback.
8. Explicit CORS origins and an integration test from the public Pages site.

Do not configure a laptop address as a public backend. Do not deploy to
Hetzner, Vercel, Render, Netlify, or Railway without an explicit decision.
