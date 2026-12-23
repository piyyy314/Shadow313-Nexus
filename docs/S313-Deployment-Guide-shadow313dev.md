# Shadow313 NEXUS deployment guide

## 1. Current platform layout

| Component | Platform | Responsibility | Current state |
|---|---|---|---|
| Source and CI | GitHub | Code, pull requests, tests, security checks | In use |
| Public website | Cloudflare Pages | Static build, previews, production hosting | In use |
| `shadow313.com` DNS | Cloudflare | Authoritative DNS and records | Active |
| `shadow313.dev` DNS | Cloudflare | Authoritative DNS and records | Active |
| Python API and SOC backend | Not yet selected | Authenticated API, persistence, SOC services | Not deployed as hosted production service |

## 2. Domains and DNS

Both domains are active Cloudflare zones. The authoritative nameservers are:

- `aldo.ns.cloudflare.com`
- `arya.ns.cloudflare.com`

The apex and `www` hostnames point to the Cloudflare Pages project `shadow313-nexus` at `shadow313-nexus.pages.dev`. Keep the Pages CNAME records DNS-only unless the Cloudflare Pages documentation for the selected setup explicitly requires otherwise.

The Pages project has all four custom hostnames attached:

- `shadow313.com`
- `www.shadow313.com`
- `shadow313.dev`
- `www.shadow313.dev`

Do not change nameservers, CAA, MX, SPF, DKIM, DMARC, or unrelated DNS records as part of a website release.

## 3. Cloudflare Pages build

The Pages project is connected directly to the GitHub repository `piyyy314/Shadow313-Nexus` and uses `master` as its production branch.

Build settings:

- Build command: `node scripts/build-public-site.cjs --cloudflare-pages`
- Output directory: `public-site`
- Root directory: repository root
- Public files: explicit allowlist in `site/public-files.json`
- Routing: `_redirects`
- Response headers: `_headers`

The build must not publish Python source, private configuration, repository archives, local bundles, environment files, or server-only credentials.

## 4. CI and release checks

GitHub Actions validates the source and the generated static artifact. Cloudflare's Git integration performs the Pages deployment.

For each production release, record:

1. Git commit SHA and merged pull request.
2. Required GitHub Actions conclusions.
3. Cloudflare Pages deployment ID and final status.
4. HTTP/TLS checks for both apex domains and both `www` aliases.
5. Static route, redirect, 404, and security-header checks.
6. Backend health only after the backend is provisioned and independently tested.

A successful static-site deployment does not prove that the Python API, database, model providers, or SOC sensors are online.

## 5. Backend boundary

The Python FastAPI backend is not currently deployed as a hosted production service. Keep API integrations fail-closed and disclose unavailable dependencies. Choose a backend runtime, database, secret-management strategy, backup policy, and operational owner before enabling production API traffic.

## 6. Explicit non-goals

- No second static hosting platform.
- No unverified hosted backend.
- No deployment claims based solely on a domain resolving or a static page loading.
