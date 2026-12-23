# Shadow313 NEXUS repository structure

**Current structure reference: 2026-12-23**

This file describes the active repository layout. Historical audit documents
retain their original snapshot dates and should not be treated as current
deployment instructions.

## Core directories

| Path | Purpose |
|---|---|
| `shadow313/` | Primary Python package: CLI, FastAPI backend, core services, detectors and integrations |
| `shadow313/api/` | Local FastAPI application and API access controls |
| `shadow313/v4/shiatoali/` | ShiatoAli SOC event ingestion, persistence, alerts, cases and API routes |
| `nexus_toolkit/` | NEXUS security and automation toolkit components |
| `shadow313_sdk/` | Python SDK |
| `shadow313_platform/` | Platform-level components |
| `functions/api/[[path]].js` | Cloudflare Pages Function; static-only until a remote backend is approved |
| `site/public-files.json` | Explicit allowlist for the public static-site build |
| `docs/` | Technical documentation, runbooks, internal research and HTML dashboards |
| `assets/` | Public static assets, including the read-only runtime status badge |
| `sentinelos/` | SentinelOS frontend and supporting assets |
| `tests/` | Python, JavaScript, integration and regression tests |
| `scripts/` | Build, audit, PowerShell, local dashboard launcher and maintenance tools |
| `docker/`, `Dockerfile`, `docker-compose.yml`, `nginx.conf` | Local container services and reverse-proxy configuration |
| `.github/workflows/` | CI, security, release and Cloudflare Pages validation workflows |
| `migrations/` | Database migration assets |
| `skills/` | Project engineering skills and workflow definitions |
| `cyber_lab/` | Lab materials and learning resources |

## Public-site files

- `index.html` and the allowlisted HTML pages are source assets.
- `_redirects` is the Cloudflare Pages static redirect manifest.
- `_headers` is the Cloudflare Pages response-header policy.
- `site/public-files.json` controls which source files are copied.
- `scripts/build-public-site.cjs` writes the generated `public-site/` output.
- `public-site/` is generated output; do not commit it as source.
- Internal Markdown research, Python modules, PowerShell scripts, Docker
  configuration, secrets and repository metadata are not part of the public
  allowlist.

## Runtime boundaries

- Cloudflare Pages hosts the public static site.
- `functions/api/[[path]].js` returns an explicit static-only/unavailable
  response for backend-dependent routes; it does not tunnel to a workstation.
- The Python FastAPI backend runs locally in Docker Compose as
  `shadow313-api`.
- Local Nginx serves the generated allowlisted pages and proxies API routes to
  the local FastAPI service.
- `scripts/open-dashboard.ps1` and `scripts/open-dashboard.sh` start the
  local stack safely and open a dashboard through
  `http://127.0.0.1:8080`.
- The project-owned Telegram bot is an optional Compose profile. It is not a
  hosted chatbot or a website hosting dependency.

## Retired artifacts

The retired provider configuration and legacy Node gateway are removed by the
Cloudflare-only cleanup branch. Historical audit reports may mention them as
former components; those references are not active configuration.
