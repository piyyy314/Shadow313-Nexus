# Backend hosting and service boundaries

## Current state

- GitHub is the source-control and CI system.
- Cloudflare DNS is authoritative for `shadow313.com` and `shadow313.dev`.
- Cloudflare Pages serves the public static website from the `Shadow313-Nexus` repository.
- The Python FastAPI application and its database-backed SOC services are not yet deployed as a hosted production backend.
- Local Docker Compose and Ollama remain development/runtime options, not proof of hosted service availability.

## Public-site and API boundary

The public site is built from the explicit `site/public-files.json` allowlist. Cloudflare Pages Functions are separate from static assets. The API adapter must fail closed when the configured backend URL or server-side credential is missing, reject redirects and unsupported routes, enforce request/response limits, and avoid logging credentials.

Do not place API keys, database URLs, or model-provider credentials in browser JavaScript or the static public-site artifact.

## Backend deployment prerequisites

Before selecting a hosted backend runtime:

1. Choose the runtime and region based on data residency, operational ownership, and cost.
2. Define the supported API routes and authentication model.
3. Select a durable database and backup/restore strategy.
4. Define secret storage, rotation, least-privilege access, and audit logging.
5. Define outbound network policy and provider allowlists.
6. Add health, readiness, and dependency checks that distinguish degraded dependencies from a healthy service.
7. Add integration tests against a disposable database and staging runtime.
8. Verify TLS, rate limits, request-size limits, timeouts, retries, and failure behavior.
9. Document recovery objectives and test a restore before production launch.

## Release verification

Record the Git commit SHA, required GitHub Actions conclusions, Cloudflare Pages deployment ID and status, DNS and TLS checks for both apex domains and both `www` aliases, route and 404 checks, security headers, and backend health only after a real backend is provisioned.

A green Pages deployment is not a green backend deployment.
