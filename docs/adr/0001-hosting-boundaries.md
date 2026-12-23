# ADR 0001: Hosting boundaries

- Status: Accepted
- Date: 2026-12-22

## Context

The repository contains a public static website, Cloudflare Pages Functions, Python application packages, optional local services, and backend-oriented SOC components. A successful static-site deployment or API health response must not be interpreted as proof that the Python backend or optional services are deployed.

## Decision

1. GitHub is the source of truth for code, review, issues, and CI.
2. Cloudflare manages authoritative DNS for `shadow313.com` and `shadow313.dev`.
3. Cloudflare Pages is the public static-site host and is connected directly to `piyyy314/Shadow313-Nexus`, production branch `master`.
4. Pages builds use `node scripts/build-public-site.cjs --cloudflare-pages` and publish the explicit `site/public-files.json` allowlist.
5. `site/routes.json`, `_redirects`, and `_headers` define static routing and response security policy. No provider-specific deployment manifest is required.
6. The Python FastAPI backend is not currently a hosted production service. Pages Functions must report backend unavailability rather than fabricate successful results.
7. Secrets belong in the runtime that consumes them, never in Git or public build output.

## Operational boundaries

- GitHub Actions validates the repository and public-site artifact. Cloudflare's Git integration performs the Pages build and deployment.
- A Pages deployment does not prove API, database, model-provider, or SOC sensor availability.
- Verify DNS delegation, Pages custom-domain status, TLS, routes, 404 handling, and security headers independently.
- Backend deployment requires a separate architecture decision, secrets plan, persistent storage plan, and end-to-end verification.
