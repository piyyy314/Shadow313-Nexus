# Shadow313 NEXUS Deployment Guide

> **Current source of truth:** [Cloudflare Pages hosting and API gateway](hosting/CLOUDFLARE_PAGES.md) and [Backend hosting and connection plan](backend-hosting.md).
>
> This document replaces the previous Vercel deployment procedure. Do not
> follow the legacy DNS, deployment, or environment-variable steps from older
> copies of this guide.

## Current deployment topology

| Layer | Current platform | State |
|---|---|---|
| Source control and CI | GitHub | Active |
| DNS for `shadow313.com` and `shadow313.dev` | Cloudflare | Both zones active |
| Public static website | Cloudflare Pages project `shadow313-nexus` | Production deployment active; four custom domains validated |
| Public API edge gateway | Cloudflare Pages Function `functions/api/[[path]].js` | Preview implementation; backend secrets not configured |
| Python FastAPI service | Provider pending | Not deployed |
| ShiatoAli persistent database | PostgreSQL adapter and migrations in repository | CI integration passes; no hosted production database selected |

The four website hostnames are `shadow313.com`, `www.shadow313.com`,
`shadow313.dev`, and `www.shadow313.dev`. They are attached to the same
Cloudflare Pages project. Do not create a second frontend project or change DNS
without an explicit architecture decision.

## Static-site deployment

Cloudflare Pages builds the allowlisted public site:

```sh
node scripts/build-public-site.cjs
```

Build output is `public-site/`. Static route aliases are defined in
`_redirects`; response security headers are defined in `_headers`. The
`/api/*` route is handled by the Pages Function and is not part of the static
file allowlist.

## Backend connection

The Pages Function remains in static-only mode until the backend host is
selected, deployed with HTTPS, and configured with these server-side Pages
secrets:

- `SHADOW313_BACKEND_URL`: HTTPS origin of FastAPI.
- `SHADOW313_BACKEND_API_KEY`: service credential matching FastAPI's
  `SHADOW313_API_KEY`.
- `SHADOW313_CLIENT_API_KEY`: separate key presented by authorized API clients.

Never expose the backend service key in browser JavaScript, HTML, public build
variables, or source control. See the backend hosting plan for the
`SHIAATOALI_DATABASE_URL` PostgreSQL connection and migration requirements.

## Release checks

1. Verify the exact Git commit and all required GitHub Actions checks.
2. Verify the Cloudflare Pages preview deployment and Pages Function build.
3. Validate the public static route map and response security headers.
4. Deploy FastAPI only after a hosting provider is explicitly selected.
5. Apply ShiatoAli database migrations and verify PostgreSQL persistence.
6. Configure Pages secrets only after the backend passes HTTPS, auth, backup,
   and restore checks.
7. Confirm the production deployment and all four custom domains.

## Legacy hosting

The old Vercel `explorer` project is paused and pending owner-approved
deletion. Its old custom-domain associations are not part of the current
Cloudflare deployment. Do not re-enable the legacy project or restore a Vercel
build configuration.
