# ADR 0001: Hosting and deployment boundaries

- **Status:** Accepted
- **Date:** 2026-12-23
- **Owners:** Shadow313 NEXUS maintainers

## Context

The repository contains a public static website, legacy Vercel gateway/configuration artifacts, Python application packages, optional local services, and backend-oriented SOC components. A website or gateway check must not be interpreted as proof that the Python backend or optional services are deployed.

## Decision

1. GitHub is the source-control, review, and CI system.
2. Cloudflare Pages is the canonical host for the public static website. The production deployment from `master` succeeded on 2026-12-22; Cloudflare API read-back reported all four custom domains active with HTTP validation active. Direct external HTTP/TLS and security-header probes remain outstanding.
3. Cloudflare is authoritative for DNS for both `shadow313.com` and `shadow313.dev`. The apex and `www` hostnames for both domains are configured to the Cloudflare Pages project. They are separate domain properties; no cross-domain redirect is assumed.
4. Vercel is retired from the approved production hosting path. Remaining Vercel configuration and gateway code are legacy compatibility artifacts only and must not be described as active hosting.
5. No hosted backend provider is selected. The Python API, database, workers, and local Docker services are not a hosted production backend. Do not provision a backend or expose API routes until a separate approved architecture decision, security review, and deployment validation exist.
6. GitHub Pages is redundant and is not an approved production host. Retire the setting only after checking external consumers and preserving any required delivery artifacts.
7. Render, Netlify, Railway, and Hetzner are not approved hosting targets unless a future ADR explicitly changes the decision.

## Consequences

- Static dashboards and marketplace pages must distinguish sample data, simulations, and unverified integrations from live telemetry.
- CI quality checks, artifact delivery, Cloudflare Pages preview deployments, and Cloudflare Pages production deployments are separate events and must be reported separately.
- No workflow may claim production deployment without a successful deployment job and a matching provider deployment record.
- Backend-dependent features remain unavailable until a real backend is provisioned, secured, and verified.
- Public website output is controlled by `site/public-files.json`. Do not add internal, confidential, founder-only, operational-log, credential, private-blueprint, or unreviewed research files to that allowlist.
- Hosting changes require an ADR update and corresponding deployment documentation.
