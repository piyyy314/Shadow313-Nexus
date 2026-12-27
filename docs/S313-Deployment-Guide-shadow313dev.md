# Shadow313 NEXUS — Cloudflare Pages Deployment Guide

> **Current deployment record · 2026-12-25**
> This guide supersedes the earlier Vercel/Hetzner deployment instructions. Keep the older migration audit in `docs/deployment-api-audit-2026-10-29.md` as historical evidence; do not follow its retired deployment steps.

## 1. Approved hosting architecture

| Component | Platform | Responsibility | Current state |
|---|---|---|---|
| Source and CI | GitHub | Repository, pull requests, tests, security checks | Active |
| Public static website | Cloudflare Pages | Static build, branch previews, production hosting | Active |
| DNS | Cloudflare | Both domain zones and public DNS records | Active |
| API gateway | Cloudflare Pages Functions | Bounded, authenticated `/api/*` gateway | Present in master; route parity and deployment checks still required |
| Python FastAPI backend | Not selected | Detection, ShiatoAli, workers, database access | Not hosted or connected |

Do not create another website project. The existing Pages project is `shadow313-nexus`, connected to `piyyy314/Shadow313-Nexus`.

## 2. Build and deployment configuration

- Production branch: `master`
- Build command: `node scripts/build-public-site.cjs --cloudflare-pages`
- Output directory: `public-site`
- Public files: explicit allowlist in `site/public-files.json`
- Route manifest: `site/routes.json`
- Cloudflare Pages redirects: `_redirects`
- Security headers: `_headers`
- Preview policy: all branches are eligible for preview deployments.

The Pages project serves these hostnames:

- `shadow313.com`
- `www.shadow313.com`
- `shadow313.dev`
- `www.shadow313.dev`

The apex and `www` DNS records in both Cloudflare zones point to the Pages project. Do not change DNS, MX, SPF, DKIM, DMARC, CAA, or proxy settings as part of an ordinary content deployment.

## 3. Standard release procedure

1. Create a focused branch and pull request.
2. Review the exact diff, including the public-file allowlist and route changes.
3. Require the relevant GitHub Actions checks to complete. A job that fails before steps start is not evidence of a test failure or success.
4. Inspect the Cloudflare Pages preview for the branch or pull request.
5. Verify the root page, dashboard routes, static assets, redirects, 404 behavior, CSP, and browser console.
6. Confirm that internal-only documents and private implementation maps are not in the public allowlist or generated sitemap.
7. Merge only after the required checks and review are complete. Cloudflare Pages then builds the production branch.
8. Read back the deployment status and custom-domain status from Cloudflare. Record the commit SHA and deployment ID.

Do not treat a successful static-site build as proof that the Python API, SOC ingestion, AI inference, database, or workers are online.

## 4. API and backend boundary

The Cloudflare Pages Function exists in the current repository and is intended to be the only public `/api/*` gateway. The legacy Node handler and `vercel.json` remain in master until the Cloudflare function has complete route coverage, security-header checks, and passing contract tests.

The FastAPI backend is not hosted. Until a backend provider is explicitly selected and provisioned, public health/status responses must continue to report static-site-only or backend-disconnected status. Do not configure fake backend URLs or expose server-side credentials to the browser.

A future backend host must provide a stable HTTPS origin, secret management, persistent storage, backup/restore, logs without credentials, and network controls. The previous Hetzner plan is deferred; do not provision it. No new paid provider or production secret is approved by this guide.

## 5. Legacy Vercel Explorer project

The separate Vercel project named `explorer` is paused and is not the production traffic path. The existing Cloudflare Pages project is already connected to the same Shadow313 repository and is the intended replacement for the public static site.

No separate Cloudflare project is required for the static site. A Cloudflare preview deployment for the legacy Explorer branch has not been confirmed in this review. Before deleting the paused Vercel project, trigger and inspect a Cloudflare preview for any branch-specific content or configuration that must be retained, and verify all four custom domains continue to serve the intended Pages deployment.

Do not delete the Vercel project, detach its domains, or revoke any associated integration until the preview and production checks are complete and the user explicitly approves the retirement action.

## 6. Rollback and evidence

Rollback by selecting a previously successful Cloudflare Pages deployment for the `shadow313-nexus` project. Record:

- Git commit SHA and pull request.
- GitHub Actions run IDs and conclusions.
- Cloudflare preview and production deployment IDs.
- HTTP/HTTPS checks for all four custom domains.
- Route, asset, CSP, and 404 checks.
- API gateway status separately from backend connectivity.
- Any remaining known limitations.

The evidence register at `/evidence` contains dated test results, historical dashboard values, and the evidence class for each metric.
