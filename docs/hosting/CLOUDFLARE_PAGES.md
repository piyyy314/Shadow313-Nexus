# Cloudflare Pages hosting

Cloudflare Pages is the canonical host for the public static website. The production deployment from `master` succeeded on 2026-12-22. Cloudflare API read-back reports all four custom domains active with HTTP validation active. A separate direct public HTTP/TLS route probe and security-header check remain to be recorded; active domain validation is not equivalent to an external route test.

## Current project configuration

- Cloudflare Pages project: `shadow313-nexus`
- Production branch: `master`
- Build command: `node scripts/build-public-site.cjs --cloudflare-pages`
- Build output: `public-site`
- Source repository: `piyyy314/Shadow313-Nexus`
- Canonical production deployment: `d3f619b9-1311-4459-b4f8-eecadfba6e35` (success), source commit `35895a806dae519342467cf08dfa54fc1988bec2`, production branch `master`, created 2026-12-22.
- Cloudflare API read-back: all four custom domains have `status=active` and `validation_data.status=active` with HTTP validation.
- Direct public HTTP/TLS route probes and security-header verification are still required; API domain validation is not a substitute for an external browser/client test.


## Pages-to-FastAPI gateway boundary

The Pages Function at `functions/api/[[path]].js` is the only public API gateway for `/api/*`. It does not serve the Node/retired hosting provider legacy function. The implementation uses an explicit method/path allowlist and fails closed.

When a separately hosted FastAPI service is ready, configure these as **Cloudflare Pages environment secrets**, separately for Production and Preview only when each environment has a trusted backend:

| Pages secret | Purpose |
| --- | --- |
| `SHADOW313_BACKEND_URL` | HTTPS origin only, e.g. `https://api.example-host.tld`; no path, credentials, query, or fragment |
| `SHADOW313_BACKEND_API_KEY` | Server-side service credential; must equal FastAPI's `SHADOW313_API_KEY` |
| `SHADOW313_CLIENT_API_KEY` | Separate client credential presented as `X-API-Key`; never reuse or expose the backend service key |

Security properties implemented in the Pages Function:

- `/api/health` and `/api/status` are public; protected routes require the client key.
- The backend credential is injected only after successful client authentication and is never returned to the browser.
- Only HTTPS backend origins are accepted. Redirects are rejected; requests are not redirected to a different host.
- Request bodies are capped at 1 MiB, upstream response bodies at 2 MiB, and upstream calls time out after 15 seconds.
- Only JSON request/response content is accepted for proxied API operations.
- CORS is restricted to the four configured Shadow313 apex/www origins; cookies and credentialed CORS are not enabled.
- Only explicitly allowlisted API methods and paths are forwarded. Unlisted routes fail with 404; unsupported methods fail with 405.
- Health/status do not claim a live backend until FastAPI responds successfully.

Do not set these secrets until the backend host is selected, deployed with TLS, and its FastAPI `SHADOW313_API_KEY` is configured. The client key must be delivered through an approved private channel to the operator using the SOC console; do not hardcode it in HTML, JavaScript, source control, or public build output.

The authenticated Pages Functions gateway was merged in PR #313 on 2026-12-23. The current Pages source includes `functions/api/[[path]].js`; the gateway reports backend connectivity as false until a separately hosted FastAPI origin and distinct service/client credentials are configured. No Cloudflare backend secrets or remote backend host have been configured by this cleanup.

## Domain and DNS state

- Both Cloudflare DNS zones (`shadow313.com` and `shadow313.dev`) are active and not paused. DNSSEC is disabled on both zones.
- The original registrar recorded by Cloudflare is Name.com; retired hosting provider was the previous DNS/hosting target, not the registrar.
- Apex and `www` CNAME records in both zones point to `shadow313-nexus.pages.dev` and are proxied.
- Both zones are active and use `aldo.ns.cloudflare.com` and `arya.ns.cloudflare.com`; DNSSEC is disabled.
- Both zones have no MX records. Both publish `v=spf1 -all` and strict DMARC rejection (`p=reject`), so neither domain is configured to receive or send mail through Google Workspace or another domain-mail provider.
- `.com` has a wildcard DKIM TXT record with an empty `p=` value; this is not a usable DKIM public key. `.dev` has no DKIM record. Do not enable mail claims or change mail DNS until the intended mail provider and exact tenant/domain verification records are confirmed.
- No wildcard DNS records were returned for `*.shadow313.com` or `*.shadow313.dev`; unlisted subdomains are not provisioned by this configuration.
- Mail DNS differs by zone: `.com` has no MX record, SPF `v=spf1 -all`, DMARC `p=reject`, and a wildcard DKIM TXT record with an empty `p=` value; `.dev` has no MX, SPF, DKIM, or DMARC records. Do not treat the empty DKIM value as an active signing key. Do not invent Google Workspace records; add them only after confirming the exact Workspace tenant/domain setup.


## Separate Cloudflare Worker

The account also contains a Worker named `personal-ai-agent`. Cloudflare's architecture read-back shows its `workers.dev` endpoint and preview deployment enabled, but no route is attached to either Shadow313 DNS zone and it is not part of the `shadow313-nexus` Pages custom-domain routing. It was left unchanged because it is not proven to be a Shadow313 website dependency.

## Migration boundaries

- Cloudflare Pages hosts the allowlisted static public site only.
- The Pages build publishes the reviewed static allowlist and uses the repository-root `functions/` directory for API routes. The former provider configuration, Node gateway, and deployment integration have been removed.
- It does not host the Python FastAPI backend or activate the existing retired hosting provider serverless API routes.
- Do not publish repository source, secrets, private artifacts, or local model files.
- Keep mail DNS independent from website DNS.
- Keep wildcard subdomains unchanged until their individual services are migrated.
- Do not claim production is live until a successful production deployment from `master` and an HTTP/TLS check against the custom domains are recorded.

## Remaining validation

1. Confirm the Pages project build command uses the Pages-safe flag and rebuild the preview.
2. Confirm the output contains only the reviewed static allowlist and the Pages Functions gateway is packaged by Cloudflare, not copied into the static public directory.
3. Run repository checks and review the complete pull-request diff and review threads.
4. Merge only after all required checks pass and the head SHA is unchanged.
5. Confirm a successful production Pages build from `master` — **completed** (deployment `d3f619b9-1311-4459-b4f8-eecadfba6e35`).
6. Confirm Cloudflare API domain validation is active for all four custom domains — **completed**; direct public HTTP/TLS route probes, core-route checks, static-asset checks, and security-header verification remain pending.
7. Confirm website API routes clearly report an unavailable backend rather than simulated operational status — the Pages Function already does this when the backend URL is absent; the authenticated Pages Function implementation was merged in PR #313; the remote FastAPI backend remains unconfigured, so backend-dependent routes must report unavailable rather than simulated success.
8. Configure Google Workspace mail DNS only if this domain is intended to host Workspace mail.
