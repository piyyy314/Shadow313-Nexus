# Cloudflare Pages hosting

Cloudflare Pages is the canonical host for the public static website. The production deployment from `master` succeeded on 2026-12-22. Cloudflare API read-back reports all four custom domains active with HTTP validation active. A separate direct public HTTP/TLS route probe and security-header check remain to be recorded.

## Current project configuration

- Cloudflare Pages project: `shadow313-nexus`
- Production branch: `master`
- Build command: `node scripts/build-public-site.cjs --cloudflare-pages`
- Build output: `public-site`
- Source repository: `piyyy314/Shadow313-Nexus`
- Canonical production deployment: `d3f619b9-1311-4459-b4f8-eecadfba6e35` (success), source commit `35895a806dae519342467cf08dfa54fc1988bec2`, production branch `master`, created 2026-12-22.
- Cloudflare API read-back: all four custom domains have `status=active` and `validation_data.status=active` with HTTP validation.
- Direct public HTTP/TLS route probes and security-header verification are still required; API domain validation is not a substitute for an external browser/client test.

## Domain and DNS state

- Both Cloudflare DNS zones (`shadow313.com` and `shadow313.dev`) are active and not paused. DNSSEC is disabled on both zones.
- The original registrar recorded by Cloudflare is Name.com; Vercel was the previous DNS/hosting target, not the registrar.
- Apex and `www` CNAME records in both zones point to `shadow313-nexus.pages.dev` (DNS-only, not proxied).
- No wildcard DNS records were returned for `*.shadow313.com` or `*.shadow313.dev`; unlisted subdomains are not provisioned by this configuration.
- Mail DNS differs by zone: `.com` has no MX record, SPF `v=spf1 -all`, DMARC `p=reject`, and a wildcard DKIM TXT record with an empty `p=` value; `.dev` has no MX, SPF, DKIM, or DMARC records. Do not treat the empty DKIM value as an active signing key. Do not invent Google Workspace records; add them only after confirming the exact Workspace tenant/domain setup.

## Migration boundaries

- Cloudflare Pages serves the allowlisted static public site and the `/api/*` edge function in `functions/api/[[path]].js`.
- The Pages-specific build excludes the legacy `api/index.js` and `vercel.json`; the disabled Vercel deployment path is not part of production delivery.
- The Pages Function proxies only allowlisted API methods and paths to a separately hosted FastAPI service when server-side bindings are configured. It does not host FastAPI or provision its database.
- See [the Cloudflare Pages → FastAPI gateway runbook](../deployment/cloudflare-pages-fastapi-proxy.md) for required bindings, authentication, limits, and validation.
- Do not publish repository source, secrets, private artifacts, or local model files.
- Keep mail DNS independent from website DNS.
- Keep wildcard subdomains unchanged until their individual services are migrated.
- Do not claim production is live until a successful production deployment from `master` and an HTTP/TLS check against the custom domains are recorded.

## Remaining validation

1. Confirm the Pages project build command uses the Pages-safe flag and rebuild the preview.
2. Confirm the output excludes `api/index.js` and `vercel.json` while retaining the intended public assets.
3. Run repository checks and review the complete pull-request diff and review threads.
4. Merge only after all required checks pass and the head SHA is unchanged.
5. Confirm a successful production Pages build from `master` — **completed** (deployment `d3f619b9-1311-4459-b4f8-eecadfba6e35`).
6. Confirm Cloudflare API domain validation is active for all four custom domains — **completed**; direct public HTTP/TLS route probes, core-route checks, static-asset checks, and security-header verification remain pending.
7. Confirm `/api/health` and `/api/status` report the actual backend connection state; protected routes must remain HTTP 503 until FastAPI and server-side bindings are configured.
8. Configure Google Workspace mail DNS only if this domain is intended to host Workspace mail.
