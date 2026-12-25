# Documentation Review — 2026-12-25

> **INTERNAL ONLY — repository maintenance record.** This review includes private operational paths, repository relationships, and security-document classifications. Keep it in the private repository; do not add it to the public-site allowlist.

## Scope

This review covered the active and adjacent repositories identified for the Shadow313 NEXUS workstream, with emphasis on Markdown documentation, dashboards, evidence records, deployment instructions, and Vercel references.

### Shadow313-Nexus

- **178 tracked Markdown files** at the updated review snapshot.
- **81** under `docs/`.
- **97** outside `docs/`.
- The remaining 31 non-generated Markdown files outside `docs/` include root project guides, GitHub templates/agent instructions, goals, cyber-lab indexes, infra/migration notes, and the installed engineering skill.
- **66 Markdown files** sit inside generated `shadow313-pytest-recovery*` output directories. They contain **17 unique contents** repeated across recovery snapshots. The unique contents were inspected; they are sample plugin/skill fixtures or test inputs, not product documentation. They contain no detected email addresses, API-token patterns, or private-key blocks in the inspected content.
- The generated recovery directories also contain non-Markdown artifacts and databases. They were not deleted in this review; check test references and artifact provenance before deciding whether to untrack or relocate them.
- `docs/workstation_setup/vps_advanced_hardening.md` contains a three-line `OPENSSH PRIVATE KEY`-shaped honeypot lure explicitly written as `HONEYPOT_TRIPWIRE_NOT_A_REAL_KEY_IF_YOU_SEE_THIS_YOU_ARE_BEING_MONITORED`. This is a fake tripwire fixture, not a real private key. No real key rotation is indicated by this finding.

### NEXUS-OmniSec-Unified

- 48 Markdown documents on the Cloudflare migration branch.
- 27 are byte-identical to matching Shadow313-Nexus documents; 21 are distinct.
- Three distinct script-style report documents were converted to readable evidence summaries, with the original report-generator content preserved under `docs/archive/`.
- The SHA-3 chain article was corrected to describe a privileged rewrite of a small local hash-chain test, not a SHA-3 break or a claim that every SIEM is vulnerable. Unsupported CVE-submission, SLH-DSA deployment, and IPFS production claims were removed.
- Five shared compliance/install documents were synchronized to current Cloudflare hosting and private-repository classification; personal location strings were removed where they were not part of a signed historical record.
- The incident-response plan was updated on the migration branch to remove stale provider/test claims, replace personal-name references with role names, and distinguish historical exercises from current authorization status.
- The raw Project Genesis chat archive, Vault integration runbook, and APT breach simulation are retained but marked internal/private. They are not public-site assets.

### Ghost-Watch-C2-Terminal-advanced-

- Seven Markdown documents were inventoried.
- README and SECURITY policy describe a local simulation workbench and simulated cryptographic components.
- CONTRIBUTING and the PR template were corrected to use simulation-only terminology, the correct repository URL, and no operational C2/BMD claims. The placeholder `security@ghostwatch.local` contact was explicitly marked as unmonitored; GitHub Private Vulnerability Reporting is the reporting path.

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

- The historical HTML comparison against commit `e884734e` identified 73 changed HTML paths across the current branch. High-value dashboard panels were checked against that baseline, and original figures were retained with provenance labels rather than replaced by generic notices.
- The current evidence register separates the 2,071 SSP UI count from the exact-commit 4,764 CI result; it also retains 3,462, 4,140, 3,554, 5,144, 5,316, 5,314, and 5,373 as distinct historical test records with their respective run/snapshot qualifications.
- Restored/qualified historical panels include 3,180 bind records, the 0.22 ms local 12-entry chain rewrite test, 8 APT29 scenario techniques, 45 WebShell signatures, 39-sample F1 claim, 172-event threat-board distribution, 7 AEGIS lab findings, 5.9 dB SNR, +55.1 Hz clock skew, 42.8% PQC readiness, and −65.2 dBm receive-power scenario value.
- The 0.22 ms result is explicitly described as a local privileged rewrite of a small toy chain—not a SHA-3 break or universal audit-log bypass. The TR-069/CWMP finding no longer carries the unrelated CVE-2026-3392 label.
- `docs/aegis_nexus.html` uses a synthetic lab host label; a malformed suffix in one label was corrected.
- Two pages remain in the private repository but were removed from the public Cloudflare allowlist: the explicitly internal competitive analysis and the legacy Vercel/Hetzner launch checklist. Their routes now redirect to public documentation/quickstart pages; the source HTML remains preserved.
- Restored the historical dashboard values in the relevant pages and linked them to `docs/evidence-register.html`.
- Distinguished CI test runs from historical dashboard counters (for example, the 2,071, 3,462, and 4,764 counts are not interchangeable).
- Distinguished self-assessed NIST/CMMC/FedRAMP mapping values from approved assessments or authorizations.
- Distinguished historical lab/scenario outputs from live production telemetry.
- Corrected the CVE-2026-3392 association: it is unrelated to the TR-069/CWMP lab finding. Current pages describe the TR-069 item without that CVE ID.
- Removed personal location/name references from the reviewed public dashboard pages and anonymized lab hostnames/credentials.
- Updated current hosting labels to Cloudflare Pages and corrected PQC status: ML-DSA-65 signing path present; ML-KEM/SLH-DSA simulated/not verified; HSM-backed custody pending; no FIPS module validation claim.

## Public-site boundary review

- `site/public-files.json` now contains 171 files, including 146 HTML pages; the sitemap contains 145 URL entries (the 404 page is excluded).
- The explicitly internal comparative-analysis page and the legacy Vercel/Hetzner launch checklist remain in the private GitHub repository but are no longer published by Cloudflare Pages. Their old aliases now route to public documentation/quickstart pages.
- The source HTML files were retained; no dashboard or evidence file was deleted as part of this public-site boundary change.
- The architecture map remains available in the private repository and public allowlist; its personal location label was removed. The AI stack map and `local_bundle/` remain excluded from public output.

## Vercel review

- Shadow313-Nexus: the #335/#336 branches remove `vercel.json` and the legacy Node API handler. The 17 workflow files on the documentation branch contain no Vercel deployment action; remaining references are protective migration tests/guards. PR #335 still has a broad deletion set and is not mergeable; do not merge before reconciling its documentation deletions.
- jsonwebtoken.github.io: PR #14 removes `.github/workflows/preview.yaml` and `.github/workflows/preview-community.yaml`; `production.yaml` is now a metadata refresh workflow, and the test workflow remains. Three recent test runs on PR #14 passed.
- NEXUS-OmniSec-Unified: PR #65 removes the legacy Vercel validation workflow and the `vercel.json` configuration from its Cloudflare migration branch; no Vercel references remain in that branch's seven workflow files. Its checks still require verification.
- jsonwebtoken.github.io: PR #14 removes Vercel deployment workflows; Cloudflare deployment is not configured yet.
- chatbot: no Vercel deployment workflow was found; Vercel AI Gateway/Blob/Functions/OTel dependencies remain in active use and must not be removed until replacements are tested.
- Ghost-Watch-C2-Terminal-advanced-: no Vercel workflow was found in the reviewed tree.
- Historical Vercel mentions in dated audit records are retained as history; current instructions identify Cloudflare Pages as the canonical Shadow313 static host.

## Review limitations and next work

- The account inventory returned 229 personal repositories and eight `shiatoali` organization repositories. This is a bounded review of five active/adjacent project repositories, not a claim that all 237 repositories have had a complete Markdown/HTML file-by-file review.
- The 150-file deletion set in Shadow313 PR #335 still requires a file-by-file reconciliation against this retention policy. PR #335 must not be merged until important docs, dashboards, and source records are restored or explicitly classified.
- The Cloudflare Functions replacement in PR #336 must be validated against API route parity before production promotion.
- The generated pytest recovery directories should be checked against current tests and provenance before a separate cleanup PR.
- PR #342 is open. Cloudflare preview deployment and GitGuardian checks succeeded; several GitHub Actions jobs failed before recording any steps, so they provide no test-pass or test-fail evidence. CI must be rerun and completed before merge.


## Additional evidence and current blockers

- Current Cloudflare Pages preview for the documentation branch succeeded and GitGuardian reported 98 commits scanned with no secrets found. The GitGuardian result is limited to 125 commits at the preceding PR head and does not replace a full history review across all repositories.
- GitHub Actions on the latest documentation-branch head still report multiple failures. The workflow job-step API returned empty step lists and the job-log endpoint returned missing log blobs for the inspected failures, so root causes could not be established from those runs. Do not count those jobs as passing or as evidence of a test regression until logs/steps are available and a fresh run completes.
- The fake SSH private-key lure in the workstation hardening guide is intentionally a honeypot artifact. It is not a credential and was not removed; the actual key rotation question is therefore not triggered by that match.
- Current branch edits preserve historical HTML and Markdown data while correcting provider status and public-site boundaries. The CI validation remains incomplete; no merge or production promotion has occurred.


## Latest PR validation state

- Shadow313 documentation/evidence PR #342 remains open and unmerged. The latest reviewed PR head is `3562730ee426843ac26bc3e379a5e5f28fca39c0`. The latest completed Actions run inspected was for the preceding head `6f320b90674bc79f717e4c83ec1b989b6b8142f1`: GitGuardian scanned 125 commits without finding secrets, but numerous jobs failed within seconds with no recorded steps and no downloadable logs; Cloudflare Pages was still in progress. No validation run has yet been observed for head `3562730`. These statuses do not establish that tests failed or passed.
- The current public allowlist validation is internally consistent: 171 files, 146 HTML pages, 145 sitemap URLs, 148 route aliases, and four static 301 redirects.
- No merge, production promotion, DNS change, Vercel project deletion, or credential revocation was performed.

- OmniSec PR #65 remains open; its latest build, CI, and nightly-scan workflows failed before any steps were recorded. No logs were available, so the failures are infrastructure/runner-unresolved rather than confirmed code-test failures.
- JWT PR #14 remains open and mergeable; its latest three `Run Tests` executions succeeded. The old Vercel preview deployment run failed on the old default-branch commit and is not part of the new workflow set.
