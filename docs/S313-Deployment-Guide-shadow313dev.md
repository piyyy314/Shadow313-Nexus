# Shadow313 NEXUS — Deployment and Hosting Guide

This guide describes the current Cloudflare/GitHub hosting boundary. It supersedes the former Vercel deployment instructions. Historical audit documents retain their original provider references where they record facts about earlier deployments.

## 1. Current architecture

| Component | Platform | Responsibility | Current state |
|---|---|---|---|
| Source control and CI | GitHub | Repository, reviews, tests, security checks | In use |
| Public website | Cloudflare Pages | Static public site and API edge function | Production deployment succeeded; PR previews enabled |
| DNS | Cloudflare | shadow313.com and shadow313.dev zones | Both zones active; all four apex/www Pages custom domains validated |
| API application | FastAPI | Authoritative application and SOC API | Not yet deployed as a hosted service |
| SOC database | PostgreSQL (recommended) | Durable shared ShiatoAli storage | Backend provider and database not provisioned |
| AI inference | Local Ollama or explicitly configured provider | Model execution | Must be configured independently |

Cloudflare Pages serves the public website and the edge API function in functions/api/[[path]].js. The Python FastAPI service and database remain separate. A healthy website does not mean that backend-dependent features are operational.

## 2. Domains and Cloudflare Pages

The Pages project is shadow313-nexus.

- Production branch: master
- Build command: node scripts/build-public-site.cjs --cloudflare-pages
- Build output: public-site/
- Source repository: piyyy314/Shadow313-Nexus
- Custom domains: shadow313.com, www.shadow313.com, shadow313.dev, www.shadow313.dev
- All four custom domains were confirmed active by Cloudflare API read-back on 2026-12-22.

The public output is built from site/public-files.json. The build must not publish repository source, local model files, private artifacts, credentials, test files, or backend configuration.

The Cloudflare Pages Function proxies only approved API methods and paths to FastAPI when its server-side environment bindings are configured. Without a backend origin, health/status responses must report backend_connected=false and protected routes must return HTTP 503.

## 3. Change and release workflow

1. Create a focused branch and pull request in GitHub.
2. Run the Python, Node, API, static-site, dependency, secret, and container checks required by CI.
3. Review the complete diff, automated review comments, and deployment preview.
4. Confirm the Pages preview uses the intended branch and expected static output.
5. Merge only after required checks and review pass.
6. Cloudflare Pages builds previews for pull requests and production from master. Verify the deployed revision in Cloudflare before announcing a release.
7. Test both apex domains and both www hostnames over HTTPS, including core routes, static assets, 404 behavior, redirects, and security headers.

A successful GitHub quality workflow is not a deployment. A successful Cloudflare Pages build is not proof that FastAPI, PostgreSQL, AI inference, or SOC ingestion is online.

## 4. Backend deployment

The FastAPI host has not been selected or provisioned. Hetzner is not the current deployment target. Select a host that supports containerized FastAPI, HTTPS, secret management, health checks, persistent storage, and managed PostgreSQL or durable encrypted volumes.

The application factory command is:

~~~sh
uvicorn shadow313.api:create_app --factory --host 0.0.0.0 --port "${PORT:-8313}"
~~~

The backend must receive SHADOW313_ENV=production and a unique SHADOW313_API_KEY of at least 32 characters. For shared production ShiatoAli storage, configure SHIAATOALI_DATABASE_URL using postgresql+psycopg:// and apply migrations with:

~~~sh
alembic -c alembic-shiatoali.ini upgrade head
~~~

Keep AI inference disabled until a reachable provider is configured. A hosted container cannot reach a developer laptop's Ollama process through localhost.

After FastAPI is deployed and verified, configure these server-side Cloudflare Pages bindings:

- SHADOW313_BACKEND_URL — root HTTPS origin of FastAPI.
- SHADOW313_BACKEND_API_KEY — same secret as FastAPI's SHADOW313_API_KEY.
- SHADOW313_CLIENT_API_KEY — separate client key, recommended.

Never expose backend credentials in browser code or static build variables. Follow [the backend hosting runbook](backend-hosting.md) and [the Cloudflare Pages gateway runbook](deployment/cloudflare-pages-fastapi-proxy.md).

## 5. Production acceptance evidence

Record the Git commit, merged pull request, CI conclusions, Cloudflare deployment ID and revision, HTTPS checks for all four hostnames, and backend acceptance results. For backend-dependent releases, also verify authenticated event ingestion, alert generation, case updates, persistence after restart, database restore, and secret-safe logs.

Current state: the Cloudflare Pages website is deployed and its custom domains are validated. Direct external route/TLS checks remain to be recorded. The hosted Python backend and production database are not yet provisioned.
