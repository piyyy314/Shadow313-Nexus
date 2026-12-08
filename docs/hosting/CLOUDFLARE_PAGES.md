# Cloudflare Pages hosting

This repository's public static website is being prepared for Cloudflare Pages as a no-cost replacement for the suspended Vercel static deployment.

## Current project configuration

- Cloudflare Pages project: `shadow313-nexus`
- Production branch: `master`
- Build command: `node scripts/build-public-site.cjs`
- Build output: `public-site`
- Source repository: `piyyy314/Shadow313-Nexus`

## Migration boundaries

- The Cloudflare Pages deployment is for the allowlisted static public site only.
- It does not host the Python FastAPI backend or activate the existing Vercel serverless API routes.
- Do not publish repository source, secrets, private artifacts, or local model files.
- Keep Google Workspace MX, SPF, DKIM, and DMARC records independent from website DNS.
- Keep wildcard subdomains unchanged until their individual services are migrated.
- Do not remove old DNS records until the replacement deployment and custom-domain TLS are verified.

## Validation required before DNS cutover

1. Confirm a successful production Pages build from `master`.
2. Verify the Pages preview URL, core pages, static assets, and security headers.
3. Confirm the apex and `www` custom domains are active with valid TLS.
4. Confirm website API routes clearly report unavailable backend status rather than simulated operational status.
5. Verify Google Workspace mail routing before any DNS changes affecting mail.
