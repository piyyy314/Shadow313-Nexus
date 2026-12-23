# ADR 0001: Hosting and deployment boundaries

- **Status:** Accepted
- **Date:** 2026-12-23
- **Owners:** Shadow313 NEXUS maintainers

## Context

The repository contains a public static website, a Cloudflare Pages Functions API gateway, Python application packages, optional local services, and backend-oriented SOC components. A successful website deployment does not prove that the Python API or optional services are deployed.

## Decision

1. GitHub is the source-control, review, and CI system.
2. Cloudflare Pages is the sole approved host for the public static website and Pages Functions gateway.
3. Cloudflare manages DNS for `shadow313.com` and `shadow313.dev`; both apex and `www` names are attached to the canonical Pages project.
4. The former Vercel project configuration, serverless gateway, and deployment integration are retired. They must not be reintroduced.
5. The Python FastAPI backend is a separate service. No hosted backend provider is selected or considered production until provisioning, authentication, TLS, persistence, monitoring, and deployment checks are verified.
6. GitHub Actions validates source and build artifacts. The Cloudflare Pages Git integration owns the production Pages deployment; a CI pass alone is not a deployment.
7. GitHub Pages, Render, Netlify, Railway, and other hosting providers are not part of the approved public-site topology unless a future ADR explicitly changes this decision.
8. Missing backend configuration must fail closed and report the backend as unavailable. The static website must not fabricate operational API results.

## Consequences

- Static dashboards must distinguish sample data, simulations, and unverified integrations from live telemetry.
- CI validation, artifact retention, Cloudflare Pages deployment, and Python backend availability are separate states and must be reported separately.
- The Pages build must publish only the reviewed `site/public-files.json` allowlist.
- Cloudflare DNS and Pages custom-domain configuration must not be deleted during repository cleanup.
- API proxy routes must remain allowlisted, bounded, HTTPS-only outside loopback, and reject redirects.
- No workflow may claim production deployment without a successful provider deployment record tied to the deployed commit.
