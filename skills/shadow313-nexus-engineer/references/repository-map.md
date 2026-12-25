# Shadow313 NEXUS repository map

## Known repository identity

- Repository: `piyyy314/Shadow313-Nexus`
- Default branch: `master` (verify repository metadata for every task).
- Visibility last verified during the 2026-12-25 audit: private. Re-check live metadata before relying on this.
- This skill is stored under `skills/shadow313-nexus-engineer/`; treat this map as orientation, not permanent truth.
- The public website is generated from the explicit `site/public-files.json` allowlist. Do not publish the repository tree or `local_bundle/` wholesale.

## Current hosting boundary (verified 2026-12-25)

- Cloudflare DNS and Cloudflare Pages are the current website/edge direction for `shadow313.com` and `shadow313.dev`.
- The static public website is served by Cloudflare Pages from the `Shadow313-Nexus` repository.
- `functions/api/[[path]].js` is the public `/api/*` gateway. It uses an explicit method/path allowlist and fails closed when backend configuration is absent.
- The Python FastAPI backend is not currently deployed or connected. No backend hosting provider has been selected or provisioned.
- The earlier Hetzner backend plan is deferred. Do not provision Hetzner or create a paid backend resource without an explicit decision.
- Vercel is retired from the current deployment architecture. Do not reintroduce Vercel project configuration, runtime code, workflows, or secrets; preserve historical migration records where useful.
- Verify current DNS, custom-domain validation, production deployment, and public HTTP/TLS behavior before claiming a route or host is operational.

## Expected subsystem boundaries

| Area | Inspect |
|---|---|
| API/backend | route registration, request validation, auth, services, persistence, error handling |
| AI integrations | gateway selection, model routing, timeout/retry policy, usage/error normalization, secret references |
| CLI | parser, command registry, handler map, command help, output contract, tests |
| Web | pages, dashboards, shared components/assets, navigation, responsive/accessibility states |
| CI/security | workflow triggers, permissions, job dependencies, scanners, artifacts, required checks |
| Deployment | Cloudflare Pages project/build config, Functions runtime/output, environment secret names |
| DNS/edge | Cloudflare zone authority, DNS records, proxy/TLS settings, Pages routing and headers |

Do not assume every directory exists or that this table is an exact current architecture. Derive the live map from the current tree and source.

## Public/private documentation boundary

- Public-facing README and website pages should be product-oriented and describe user-facing capabilities, supported setup, and clearly labeled demonstrations.
- Keep internal service topology, private operational procedures, confidential assessments, detailed threat research, personal workstation instructions, and credentials/private fixtures out of the public allowlist.
- Preserve valuable audits, architecture decisions, security guides, historical evidence, and original dashboards in the private repository unless they are genuinely confidential secrets that require secure removal or rotation.
- Distinguish source code present from deployed functionality; distinguish simulated telemetry from measured production telemetry.
- A successful static-site build or website deployment does not prove the FastAPI backend, ShiatoAli ingestion, AI inference, scan workers, or PostgreSQL are deployed.

## Task discipline

- Confirm repository, branch, commit SHA, visibility, working-tree state, open PRs, and applicable instructions before editing.
- Inspect the relevant source, tests, docs, public allowlist, and exact-commit CI before changes.
- Keep changes isolated and reviewable. Preserve unrelated work and history.
- Never merge, force-push, delete source records, change production settings, rotate credentials, or deploy without explicit task-specific authorization and verification.
