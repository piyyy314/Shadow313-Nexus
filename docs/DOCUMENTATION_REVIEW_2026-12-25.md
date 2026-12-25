# Documentation Review — 2026-12-25

> **INTERNAL ONLY — repository maintenance record.** This review includes private operational paths, repository relationships, and security-document classifications. Keep it in the private repository; do not add it to the public-site allowlist.

## Scope

This review covered the active and adjacent repositories identified for the Shadow313 NEXUS workstream, with emphasis on Markdown documentation, dashboards, evidence records, deployment instructions, and Vercel references.

### Shadow313-Nexus

- **177 tracked Markdown files** at the reviewed branch snapshot.
- **80** under `docs/`.
- **97** outside `docs/`.
- The remaining 31 non-generated Markdown files outside `docs/` include root project guides, GitHub templates/agent instructions, goals, cyber-lab indexes, infra/migration notes, and the installed engineering skill.
- **66 Markdown files** sit inside generated `shadow313-pytest-recovery*` output directories. They contain **17 unique contents** repeated across recovery snapshots. The unique contents were inspected; they are sample plugin/skill fixtures or test inputs, not product documentation. They contain no detected email addresses, API-token patterns, or private-key blocks in the inspected content.
- The generated recovery directories also contain non-Markdown artifacts and databases. They were not deleted in this review; check test references and artifact provenance before deciding whether to untrack or relocate them.

### NEXUS-OmniSec-Unified

- 44 Markdown documents under `docs/`.
- 40 are byte-identical to matching Shadow313-Nexus documents.
- Four are distinct: the incident-response plan and three OmniSec-specific archives/runbooks.
- The incident-response plan was updated on the migration branch to remove stale provider/test claims, replace personal-name references with role names, and distinguish historical exercises from current authorization status.
- The raw Project Genesis chat archive, Vault integration runbook, and APT breach simulation are retained but marked internal/private. They are not public-site assets.

### Ghost-Watch-C2-Terminal-advanced-

- Five Markdown documents were inventoried.
- README and SECURITY policy already described a simulation workbench and simulated cryptographic components.
- CONTRIBUTING previously overstated the project as a deployed C2, active cyber-defense, and ballistic-missile-defense system. It was corrected to match the simulation-only scope in PR #8.

### jsonwebtoken.github.io

- One README was reviewed.
- PR #14 removes the three Vercel deployment workflows and replaces the default Vercel deployment instructions with a neutral migration status.
- No Cloudflare Pages/Workers deployment configuration was found in the reviewed tree. `vercel.json` and `@vercel/analytics` remain legacy provider artifacts; this repository is not yet a verified Cloudflare deployment.

### chatbot

- One README was reviewed.
- No Vercel deployment workflow was found in the reviewed tree.
- The app still depends on Vercel runtime services/packages (AI Gateway, Blob, Functions, OTel/Analytics). Do not remove these dependencies until replacements and end-to-end behavior are validated.

## Documentation decisions

| Material | Decision | Reason |
|---|---|---|
| Product README, SECURITY, CONTRIBUTING, changelog, setup, and user-facing guides | Keep; correct stale hosting/setup instructions | Important project documentation belongs in GitHub. |
| Architecture audits, historical security reports, operational guides, and research records | Keep with dated/superseded notes | Preserve provenance; do not delete merely because they discuss architecture or operations. |
| Historical dashboard HTML | Keep in the private archive and restore key historical values to current dashboards | Preserve original design and evidence without presenting old values as current live telemetry. |
| Raw chat history, Vault/secret-path runbooks, APT simulation, AI stack map, and VSAT/tactical lab pages | Keep in the private repository; do not publish | These contain private operational, architecture, or lab details. |
| Script-style Markdown report generators | Preserve original source under `docs/archive/`; replace the misleading `.md` wrapper with readable evidence summaries | A file named `.md` should render as documentation, while raw source remains recoverable. |
| Third-party Dell security-advisory page copy | Removed from the archive; replaced with a canonical source reference | Avoid redistributing a full third-party page. |
| Generated pytest recovery fixtures | Keep pending a separate cleanup decision | 66 Markdown paths reduce to 17 unique sample contents; full artifact directories need reference/provenance checks before deletion. |

## Dashboard and evidence corrections

- Restored the historical dashboard values in the relevant pages and linked them to `docs/evidence-register.html`.
- Distinguished CI test runs from historical dashboard counters (for example, the 2,071, 3,462, and 4,764 counts are not interchangeable).
- Distinguished self-assessed NIST/CMMC/FedRAMP mapping values from approved assessments or authorizations.
- Distinguished historical lab/scenario outputs from live production telemetry.
- Corrected the CVE-2026-3392 association: it is unrelated to the TR-069/CWMP lab finding. Current pages describe the TR-069 item without that CVE ID.
- Removed personal location/name references from the reviewed public dashboard pages and anonymized lab hostnames/credentials.
- Updated current hosting labels to Cloudflare Pages and corrected PQC status: ML-DSA-65 signing path present; ML-KEM/SLH-DSA simulated/not verified; HSM-backed custody pending; no FIPS module validation claim.

## Vercel review

- Shadow313-Nexus: Vercel retirement remains coordinated across PRs #335/#336 and the current documentation/evidence PR #342. Do not merge the older deletion branch before reconciling its broad documentation deletions.
- jsonwebtoken.github.io: PR #14 removes Vercel deployment workflows; Cloudflare deployment is not configured yet.
- chatbot: Vercel runtime dependencies remain in active use; no deployment workflow was found.
- Ghost-Watch-C2-Terminal-advanced-: no Vercel workflow was found in the reviewed tree.
- Historical Vercel mentions in dated audit records are retained as history; current instructions identify Cloudflare Pages as the canonical Shadow313 static host.

## Review limitations and next work

- This is a bounded review of the active/adjacent repositories listed above, not a claim that every one of the user's accessible GitHub repositories has been read.
- The 150-file deletion set in Shadow313 PR #335 still requires a file-by-file reconciliation against this retention policy. PR #335 must not be merged until important docs, dashboards, and source records are restored or explicitly classified.
- The Cloudflare Functions replacement in PR #336 must be validated against API route parity before production promotion.
- The generated pytest recovery directories should be checked against current tests and provenance before a separate cleanup PR.
- PR #342 is open. Cloudflare preview deployment and GitGuardian checks succeeded; several GitHub Actions jobs failed before recording any steps, so they provide no test-pass or test-fail evidence. CI must be rerun and completed before merge.
