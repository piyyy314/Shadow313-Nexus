# ADR 0002: Transition from Vercel to Cloudflare Pages and GitHub Pages

- **Status:** Accepted (Supersedes Vercel hosting clauses in ADR 0001)
- **Date:** 2026-12-19
- **Owners:** Shadow313 NEXUS maintainers

## Context
Vercel static hosting was suspended, leaving `shadow313.dev` DNS split from `shadow313.com` and `security@shadow313.dev` / `ops@shadow313.dev` without active MX routing.

## Decision
1. **Cloudflare Pages (`shadow313-nexus.pages.dev`)** is the primary static host and edge gateway (`functions/api/[[path]].js`) for both `shadow313.com` and `shadow313.dev`, built via `node scripts/build-public-site.cjs --cloudflare-pages` (which strips `api/index.js` and `vercel.json` from static assets).
2. **Cloudflare DNS & Email Routing** manage both `shadow313.com` and `shadow313.dev` (including MX/SPF/DKIM forwarding for `security@` and `ops@`).
3. **GitHub Pages** serves exclusively as the secondary OIDC-published delivery artifact portal via `.github/workflows/deliver.yml` (`dist/` output only, never the repository root).
4. **Hetzner Wolfi Backend** remains a separate fail-closed origin activated only when `SHADOW313_BACKEND_URL` and `SHADOW313_BACKEND_API_KEY` are configured in Cloudflare Pages environment secrets.
