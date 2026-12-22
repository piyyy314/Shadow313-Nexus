# Cloudflare Pages hosting

Cloudflare Pages is the intended host for the public static website. A pull-request preview deployment has succeeded; production serving and custom-domain routing remain unverified until the checks below are recorded.

## Current project configuration

- Cloudflare Pages project: `shadow313-nexus`
- Production branch: `master`
- Build command: `node scripts/build-public-site.cjs --cloudflare-pages`
- Build output: `public-site`
- Source repository: `piyyy314/Shadow313-Nexus`
- Pages build command is configured in Cloudflare to use the Pages-safe flag; verify the latest preview deployment uses this command.
- Historical Cloudflare UI checks reported both custom domains as active; this was not re-verified in the current audit. Do not claim production serving until a successful canonical deployment and public HTTP/TLS verification are recorded.

## Domain and DNS state

- Cloudflare is the active authoritative DNS provider for `shadow313.com`.
- The original registrar recorded by Cloudflare is Name.com; Vercel was the previous DNS/hosting target, not the registrar.
- The intended apex and `www` records point to `shadow313-nexus.pages.dev`; re-check the live DNS zone before relying on this state.
- Re-verify each custom domain after the next production deployment.
- Wildcard subdomain records still point to the previous Vercel addresses and must be migrated service-by-service.
- No MX, SPF, DKIM, or DMARC records were present in the inspected Cloudflare zone snapshot. Do not invent Google Workspace mail records; add them only after confirming the exact Workspace domain configuration.

## Migration boundaries

- Cloudflare Pages hosts the allowlisted static public site only.
- The Pages-specific build excludes `api/index.js` and `vercel.json`. The GitHub Actions Vercel deployment workflow is disabled; residual Vercel config and gateway code remain only as legacy compatibility artifacts.
- It does not host the Python FastAPI backend or activate the existing Vercel serverless API routes.
- Do not publish repository source, secrets, private artifacts, or local model files.
- Keep mail DNS independent from website DNS.
- Keep wildcard subdomains unchanged until their individual services are migrated.
- Do not claim production is live until a successful production deployment from `master` and an HTTP/TLS check against the custom domains are recorded.

## Remaining validation

1. Confirm the Pages project build command uses the Pages-safe flag and rebuild the preview.
2. Confirm the output excludes `api/index.js` and `vercel.json` while retaining the intended public assets.
3. Run repository checks and review the complete pull-request diff and review threads.
4. Merge only after all required checks pass and the head SHA is unchanged.
5. Confirm a successful production Pages build from `master`.
6. Verify the custom domains, core routes, static assets, and security headers.
7. Confirm website API routes clearly report an unavailable backend rather than simulated operational status.
8. Configure Google Workspace mail DNS only if this domain is intended to host Workspace mail.
