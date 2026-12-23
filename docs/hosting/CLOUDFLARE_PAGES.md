# Cloudflare Pages deployment

**Current state: 2026-12-23**

Cloudflare Pages is the canonical public static-site host for Shadow313 NEXUS.
GitHub is the source-control and CI system. Vercel is retired and is not a
production deployment target.

## Pages project

- Project: `shadow313-nexus`
- Source repository: `piyyy314/Shadow313-Nexus`
- Production branch: `master`
- Build command: `node scripts/build-public-site.cjs --cloudflare-pages`
- Output directory: `public-site`
- Publication boundary: `site/public-files.json`
- Redirect manifest: `_redirects`
- Response headers: `_headers`

The build copies only allowlisted static files. It does not publish Python
source, internal research Markdown, workstation scripts, repository metadata,
or the local Docker configuration.

## Domains, DNS and certificates

Cloudflare API readback reports all four Pages custom domains active:

- `shadow313.com`
- `www.shadow313.com`
- `shadow313.dev`
- `www.shadow313.dev`

Both Cloudflare zones are active. The apex and `www` CNAME records in each
zone point to the Pages project and are proxied. Always Use HTTPS is enabled
for both zones. Cloudflare Universal SSL certificate packs report active.

DNSSEC remains disabled pending registrar-side DS coordination. Do not enable
DNSSEC until the registrar's DS record can be published and verified. Mail
records were not changed during the Pages repair.

The Cloudflare Pages custom-domain status and certificate API state are not a
substitute for external verification from multiple resolvers. Recheck DNS,
HTTPS redirects, certificate chains, and response headers after each DNS or
deployment change.

## Worker routing

A stale `shadow313-nexus` Worker route intercepted the apex homepage and
returned a placeholder response. The route has been removed. Cloudflare
readback now reports no Worker routes on either domain zone and no deployed
Worker named `shadow313-nexus`. The separate `personal-ai-agent` Worker is
not part of this website cleanup and was not changed.

## API and backend boundary

`functions/api/[[path]].js` is a Cloudflare Pages Function that returns an
explicit static-only/unavailable response for backend-dependent routes until a
separately hosted, authenticated FastAPI origin is approved and deployed.
It does not tunnel into a developer laptop or expose local Docker services.

The Python API currently runs in the local Docker Compose stack. Local Nginx
serves the allowlisted HTML pages from a generated `public_site` volume and
proxies API paths to the local FastAPI container. Its `/health` endpoint
proxies to the actual API health route rather than returning a hard-coded
success response.

## Local start and verification

Windows PowerShell:

```powershell
.\scripts\open-dashboard.ps1 -Dashboard shiatoali
```

Bash / WSL / Git Bash:

```bash
bash scripts/open-dashboard.sh shiatoali
```

Manual verification:

```bash
docker compose config --quiet
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8080/site-health
curl -fsS http://127.0.0.1:8080/health
curl -fsS http://127.0.0.1:8080/api/status
```

Do not use `docker compose down -v` for routine recovery; it deletes
persistent volumes. The local Nginx certificate is self-signed for localhost
and is separate from Cloudflare's public edge certificate.

## Remaining Vercel account cleanup

The connected Vercel team currently exposes two old projects:

- `explorer`: linked to `piyyy314/Shadow313-Nexus`; the four Shadow313
  custom domains are still attached to this inactive/blocked project.
- `chatbot`: linked to the separate `piyyy314/chatbot` repository; it has a
  production deployment but is inactive at the project level.

Official project-deletion review links were generated for the account owner.
Neither project nor either GitHub repository has been deleted automatically;
Vercel requires the account owner to review and confirm deletion. After
project deletion, remove the Vercel GitHub App from GitHub Settings if it is
still installed. The connected GitHub interface did not expose a Vercel App
installation that could be uninstalled here.

## Retired hosting

Vercel configuration, the old Node gateway, Vercel AI Gateway defaults, and
Vercel-specific deployment assumptions are removed by the Cloudflare-only
cleanup branch. Historical audit documents may still mention Vercel to record
the former architecture; those references are historical, not active runtime
dependencies.
