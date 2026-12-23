# Shadow313 NEXUS — Platform Integration Status

**Last verified:** 2026-12-23

## Hosting and DNS

- Cloudflare zones for `shadow313.com` and `shadow313.dev` report **active**.
- Apex and `www` DNS records point to the Cloudflare Pages project and are proxied.
- Pages project: `shadow313-nexus`.
- Git source: `piyyy314/Shadow313-Nexus`, production branch `master`.
- Build command: `node scripts/build-public-site.cjs --cloudflare-pages`.
- Output directory: `public-site`.
- All four custom domains report active validation and certificate status.
- The production deployment recorded by Cloudflare completed successfully.

Cloudflare account state is the authority for the public website. Repository configuration alone is not proof of a successful deployment.

## Runtime boundaries

- Cloudflare Pages serves the allowlisted public static site.
- The Pages Function in `functions/api/[[path]].js` is static-only. It reports website health and returns an explicit unavailable response for backend-dependent routes until a separately hosted authenticated backend is approved and deployed.
- The Python FastAPI service runs in the local Docker Compose stack as `shadow313-api`.
- Local Nginx serves the allowlisted dashboard pages and proxies API paths to the actual local FastAPI service.
- The local runtime badge reports API and AI-provider health separately.
- Static demo events, sample dashboards, and coverage examples are not live security telemetry.

## System of record

- `shadow313/` is the canonical Python package, CLI, API, SDK, and platform implementation.
- `sentinelos/` is the dashboard/UI subsystem in this repository.
- ShiatoAli SOC is embedded under `shadow313/v4/shiatoali/`; do not create duplicate event or case stores without an architecture decision.
- GitHub is the source-control, review, and CI system.
- No remote Python backend provider has been selected.

## Required security boundaries

- Browser clients must never receive server API keys or database credentials.
- Public Pages Functions must not forward to a developer laptop, localhost, private Docker networks, or an unapproved origin.
- Backend-dependent routes must fail closed and report their actual unavailable state.
- High-impact response actions require explicit operator approval and an auditable actor.
- Local recovery must preserve Docker volumes and existing non-empty secrets.

## Verification still required

- Direct external DNS resolution and HTTPS/TLS probes from independent networks.
- Public response-header and redirect checks for all four custom domains.
- Full local Docker Compose startup and real API health verification on the operator's workstation.
- Hosted backend integration tests only after a provider and authenticated origin are approved.

A successful Pages deployment proves the static-site build and deployment stage for its commit. It does not prove that the Python API, local services, AI providers, or optional integrations are deployed or online.
