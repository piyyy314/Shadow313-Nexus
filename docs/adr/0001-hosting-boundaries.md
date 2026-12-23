# ADR 0001: Hosting and runtime boundaries

- **Status:** Accepted
- **Date:** 2026-12-23
- **Owners:** Shadow313 NEXUS maintainers

## Context

Shadow313 NEXUS contains a static public website, a Python FastAPI backend,
local Docker Compose services, and HTML dashboards. These components have
different trust boundaries and must not be conflated.

The previous Vercel deployment and Vercel AI Gateway configuration are retired.
Cloudflare is the authoritative DNS and static-site platform. GitHub is the
source-control and CI system. No remote Python backend provider has been
selected.

The old Vercel projects `explorer` and `chatbot` still require owner-confirmed
deletion. The `explorer` project retains old custom-domain attachments. The
repository and Cloudflare DNS/Pages configuration no longer depend on them.

## Decision

1. **Cloudflare Pages is the canonical public static-site host.**
   - Production source: `piyyy314/Shadow313-Nexus`, branch `master`.
   - Build: `node scripts/build-public-site.cjs --cloudflare-pages`.
   - Output: `public-site/`.
   - Publication is constrained by `site/public-files.json`.
   - `_redirects` and `_headers` are the Pages routing and response-header
     source files.

2. **Cloudflare DNS and edge TLS are authoritative for both domains.**
   - `shadow313.com`, `www.shadow313.com`,
     `shadow313.dev`, and `www.shadow313.dev` are Pages custom domains.
   - Their Pages custom-domain status and Universal SSL certificate packs
     report active.
   - Apex and `www` CNAME records are proxied; Always Use HTTPS is enabled.
   - DNSSEC remains disabled until registrar-side DS configuration is
     coordinated and verified.

3. **The public Pages Function is static-only.**
   - `functions/api/[[path]].js` reports backend-dependent routes as
     unavailable until a separately hosted FastAPI origin is approved.
   - It must not proxy to a laptop, localhost, private Docker network, or
     unapproved third-party service.
   - Browser code must never receive a server API key.

4. **The Python API is local Docker Compose infrastructure.**
   - `shadow313-api` runs inside the Compose network.
   - Local Nginx exposes loopback-only ports and serves the allowlisted static
     dashboard files.
   - Nginx `/health` proxies to the real FastAPI health endpoint.
   - The local runtime status badge reports API and AI backend state separately.

5. **The project-owned Telegram bot remains an optional local integration.**
   - It is controlled by the `telegram` Compose profile.
   - It is not a Vercel chatbot and is not required for the public website.
   - It must remain disabled unless its token and chat allowlist are configured.

6. **No second hosting provider is approved.**
   - Hetzner, Vercel, Render, Netlify and Railway are not active production
     targets.
   - A future remote backend requires a separate ADR and security review.

## Consequences

- Public dashboards can load as static HTML on Cloudflare Pages.
- Local dashboards can be served from the generated allowlist at
  `http://127.0.0.1:8080/docs/` and can reach the local API through same-origin
  Nginx routes.
- Direct `file://` opening is not a supported live-API mode; use the local
  PowerShell or Bash launcher.
- Static sample dashboards remain labelled as samples. Runtime health status
  does not convert sample events into observed telemetry.
- The local Nginx certificate is self-signed for localhost and is independent
  of Cloudflare's public edge certificates.

## Rejected alternatives

- Returning fake success responses from the Pages Function.
- Embedding API keys in HTML, JavaScript, static build variables or public
  source files.
- Routing public traffic to a developer laptop or private Docker address.
- Keeping a Vercel gateway as a hidden fallback after retiring Vercel hosting.
- Enabling DNSSEC before the registrar DS record can be installed and verified.

## Verification requirements

- Cloudflare API confirms active zones, custom domains, certificates, proxy
  state and Always Use HTTPS.
- CI validates the static publication allowlist, redirect destinations,
  headers, dashboard assets and Docker/Nginx configuration.
- Local startup verifies Compose configuration and the real API health route.
- A hosted backend remains unapproved until an explicit provider and
  authenticated origin are deployed and tested.
