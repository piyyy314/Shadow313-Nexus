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
- The architecture dashboard and deep code-analysis/ecosystem map remain in the private repository but are excluded from the public allowlist because they expose internal service topology, local service ports, repository relationships, code-level findings, and PAT setup guidance. Their `/architecture` and `/analysis` aliases now resolve to the public documentation index. The AI stack map and `local_bundle/` remain excluded from public output.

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
- PR #335's current diff has five whole-file removals: four heading-only Cyber Lab README placeholders and one retired navigation guard. The earlier 150-file count was a preliminary misclassification and is superseded by the later tree comparison. PR #335 still requires branch reconciliation and passing CI before merge.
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


## Live verification addendum — 2026-12-25 18:24 EST

- The repository visibility check confirms `piyyy314/Shadow313-Nexus` is **private**. Internal-only architecture, security, compliance, and operations records can remain in this private repository; public-site exposure is controlled separately by the explicit allowlist.
- The public architecture dashboard (`docs/shadow313-nexus-architecture.html`) includes local service ports, service/component topology, repository details, and a PAT setup instruction. The deep-analysis page (`docs/shadow313-analysis.html`) includes historical code-level vulnerability findings and ecosystem repository mapping. Both source files are retained in the private repository but removed from `site/public-files.json`; their route aliases now resolve to the public documentation index, and both sitemap entries are removed.
- Personal-location strings were removed from `docs/shadow313-analysis.html` and `docs/technical-deep-dive.html` (three replacements in each file). A follow-up read confirmed zero remaining matches for Ottawa, Ontario, Gloucester, or Canada in those two files.
- The public allowlist now has 169 entries, including 144 HTML pages. The sitemap has 143 URLs. The 148 route aliases and four static 301 redirects remain unchanged.
- Preliminary patch-hunk analysis incorrectly classified 150 paths as complete-file deletions. This count was later corrected by tree comparison and direct file read-back: the current PR #335 diff removes five whole files only. The historical architecture audits, event-bus and plugin security guides, repository structure and hosting records, ShiatoAli guides, security dispositions, Vault/OIDC guidance, compliance rehearsal records, and original dashboards are present on the current PR #335 branch.
- PR #335 and PR #342 have 68 overlapping changed paths. This is changed-path overlap, not a deletion count. Reconcile the overlapping edits individually; the current PR #335 diff has five whole-file removals.
- PR #336 removes five complete legacy files: `api/index.js`, `docs/audit-repair-status.csv`, `scripts/route-guardian.py`, `tests/vercel-api.test.cjs`, and `vercel.json`. Its `secrets_manager.py` and test changes remove only the retired Vercel-token registry entry/assertion; the secrets manager module and its tests remain. PR #336's base commit is 33 commits behind PR #335's current head and needs branch reconciliation before merge.
- Validation snapshot for PR #342 commit `162071a75e4b0cbb261c17edcc00162ee77a29c7`: ten Actions workflows completed with failure and one remained queued. Representative job-step arrays were empty and downloadable logs were unavailable, so no specific code-test failure root cause is established.
- JWT PR #14 current head `389b9f239ed60631d04cf1216e2a6d1460b86e5b` has a successful `Run Tests` workflow: quality and test jobs both passed, including lint, type-check, build, Vitest, and Playwright.
- No PR was merged, no production deployment was promoted, and no DNS or hosting credentials were changed during this continuation.



## Live verification addendum — 2026-12-25 18:50 EST

### PR #342 current-head validation

- Latest PR #342 head verified: `37d505d8d2898967676c230efaec53ab8a29a28c`; PR remains open and unmerged.
- Eleven Actions workflow runs are associated with that exact head. All eleven runs currently report `completed / failure`: Full Pre-Deploy Validation, Cloudflare Pages deployment, PR Checks, Nightly Security Scan, Public HTML and Route Audit, Public Site Validation, Shadow313 CI/CD, Supply-Chain/CVE Pipeline, Wolfi Runtime Evaluation, Release Readiness Gate, and API Endpoint Validation.
- Job summaries are available for the inspected runs. The aggregate validation workflow reports failures in repository completeness audit, file integrity/route validation, and the required Wolfi container security gate; its downstream validation jobs were skipped. PR Checks reports failures in Gitleaks, Bandit, Semgrep, Python 3.11 tests, dependency audit, lint, and Hadolint; Python 3.12 was cancelled. Public HTML/route audit and public-site validation each report a failed job. Other workflow-level jobs also report failures.
- The GitHub Actions job-step API returned empty arrays for representative failed jobs. Job-log downloads returned 404 `BlobNotFound`. Therefore, exact failing steps and root causes are unavailable. Record these as FAILED / ROOT CAUSE UNKNOWN; do not infer scanner findings, test regressions, or deployment faults without logs.
- Cloudflare preview and production deployment jobs were skipped after the Cloudflare validation job failed. No deployment promotion occurred.
- Current PR #342 branch public-site configuration read-back: `site/public-files.json` has 169 entries (144 HTML); `sitemap.xml` has 143 URLs; `site/routes.json` contains 148 static rewrite entries; `_redirects` documents 148 static 200 rewrites and four static 301 redirects. The `/architecture` and `/analysis` routes both resolve to `/docs/index.html`.

### PR #335 deletion reconciliation — initial content review

- Preliminary patch-hunk review flagged 150 possible deletion candidates, but that was not a verified whole-file count. The later current-tree comparison confirms 246 changed paths: 239 modified, two added, and five removed. This corrected count supersedes the preliminary estimate.
- The following deleted files have now received direct content review from the current master branch:
  - Internal account audit prompt: `docs/prompts/SHADOW313_MASTER_ACCOUNT_AUDIT.md`.
  - Identity architecture blueprint: `docs/identity/identity-platform-blueprint.md`.
  - VSAT/SIGINT reports, hardening checklist, YARA report, telemetry/event log, tactical intelligence reports, and war-games report under `docs/vsat/`.
  - CMMC Wave 1 simulated audit rehearsal and training/incident-response records under `docs/cmmc_wave1/`.
  - Workstation VPN and security-workstation setup guides, including the Dell driver-update script.
  - Vault/OIDC rotation guidance, Debian/Wolfi vulnerability disposition, and Cloudflare Pages hosting guide.
- Initial classification:
  - **Retain privately:** account audit prompt, identity blueprint, Vault/OIDC runbook, CMMC rehearsal and incident-response records, detailed VSAT/SIGINT lab reports, and workstation setup guides. These contain internal implementation context, personal/project identifiers, sensitive-looking operational details, or security procedures; they are not in the current PR #342 public allowlist.
  - **Retain as historical/simulation evidence with explicit labels:** CMMC rehearsal and training material, VSAT war-game and RF-jamming material, YARA scan output, and telemetry records. The CMMC rehearsal explicitly states that it is simulated and not an assessment; the RF report explicitly describes a simulation; some telemetry records contain internally inconsistent or unverified operational assertions. They must not be represented as real-world assessment results or live operational telemetry.
  - **Review before any public reuse:** generic hardening/installation guidance and the identity product blueprint. Remove personal-location metadata and internal integration details before any public adaptation; preserve original records privately.
  - **No evidence of a need to delete these records from the private repository** was found in this sample. Their non-public classification is not equivalent to a deletion recommendation.
- The checked internal/account, identity, VSAT, CMMC, and Vault paths are absent from the current PR #342 public allowlist. This verifies allowlist exclusion only; it does not constitute a complete audit of every published page or every file in the 150-file deletion set.
- This initial content sample was based on the preliminary deletion-candidate list. It does not describe the current whole-file deletion set, which is five files; see the corrected PR #335 inventory below.

### CI evidence limitation

- Representative job-step requests for failed PR #342 jobs returned empty step lists; representative job-log requests returned `BlobNotFound` (HTTP 404). This is an evidence retrieval failure, not proof that the jobs did not execute. Preserve the exact run/job identifiers in the audit trail and obtain fresh, inspectable runs before deciding whether failures are code, test, scanner, permission, runner, network, or configuration issues.

No PR was merged, no issue was closed, no production deployment was promoted, no DNS was changed, and no credentials were rotated or revoked in this update.


### Additional sensitive-document review — 2026-12-25

- Directly reviewed additional deleted records: `docs/ghost-watch/S313-Advanced-Canary-Trap-System-Design.md`, `docs/attack_chain_mapping.md`, `docs/crqc_attack_surface_analysis.md`, `docs/evasion_technique_analysis.md`, and `docs/pipeline-security-analysis.md`.
- The Ghost-Watch design is explicitly classified internal and contains private system topology, implementation assumptions, an emergency-gateway description, and a mnemonic-like recovery phrase. The phrase is not reproduced here. Treat it as compromised if it was ever used as a real wallet/recovery seed; verify privately whether it was a dummy fixture, and rotate/recover any associated assets through the wallet/provider's secure process if it was real. Do not publish the source document or phrase.
- The pipeline-security analysis contains CI secret names, token exposure assumptions, workflow-injection examples, and infrastructure details. It is valuable security documentation but should remain private; examples must be clearly marked hypothetical and validated against current workflow triggers before being treated as live findings.
- The attack-chain and evasion-analysis records contain detailed exploit/evasion descriptions and strong assertions about detections, blocking, and telemetry. Retain as private historical research, but label each operational assertion as simulated, historical, or independently verified against a specific artifact. Do not treat narrative timestamps or status labels alone as proof of a real incident or successful enforcement.
- The CRQC attack-surface analysis is a research/simulation artifact. Preserve its provenance and distinguish theoretical analysis, controlled simulation, implemented controls, and observed production behavior.
- These paths are not approved public-site assets. No content from this sample was copied into the public allowlist. This adds content review coverage only; it does not complete the remaining PR #335 deletion review.


### CMMC / SSP record review — 2026-12-25

- Directly reviewed the deleted AT policy, CA readiness package, PS acceptable-use agreement, PS policy, ConMon rehearsal, and draft SSP worksheet.
- The CA readiness package and ConMon rehearsal explicitly state that there is no FedRAMP authorization, no agency sponsor, no 3PAO/C3PAO assessment, no CMMC certification, and no SOC 2 report. They also correct earlier simulated/planned cryptographic and monitoring claims. Preserve these corrective statements with the historical records.
- The AT/PS policies and AUA contain named operator details, personal location references, internal control procedures, and self-certification records. Retain privately; do not publish these personal or internal records.
- The SSP worksheet is especially important to retain because it expressly says it is illustrative, not an approved SSP or evidence of compliance; it records that production authorization is not established, describes components as development/prototype/experimental where appropriate, and distinguishes repository-level code from deployed controls. Although its document-control table labels it “Public project documentation,” the reviewed copy is not in the current public allowlist and should remain private until a separate public-safe rewrite is approved.
- These documents are not disposable duplicates. They preserve audit-preparation history, candid limitations, and explicit anti-overclaiming corrections. Deleting them from the private repository would remove useful provenance.
- The checked CMMC/SSP, attack-chain, evasion, pipeline-security, and Ghost-Watch design paths are all absent from the PR #342 public allowlist. No change to the allowlist was required for these reviewed files.
- This review remains a sample of the 150 whole-file deletions; unreviewed paths remain unclassified.


### Architecture, deployment, and ShiatoAli record review — 2026-12-25

- Reviewed the quantum-platform implementation plan and proposal review. These are useful product/engineering records that separate implemented local simulator foundations from planned algorithms/providers, identify unsafe or misleading transcript snippets, and require typed plans, known-answer tests, cost controls, and explicit simulator-versus-hardware labeling. Retain privately as planning history; do not delete or present planned features as shipped.
- Reviewed the repository architecture map. It defines component ownership, lifecycle states, public-site allowlisting, and release boundaries. It is useful governance documentation and should be retained privately; public-facing summaries can be derived from it without exposing internal paths or implementation topology.
- Reviewed the ZTAS architecture specification. It contains detailed hardware/hypervisor/TPM trust claims that must be reconciled with the current implementation evidence before any claim is repeated. Retain as historical design material, clearly marked proposal/aspirational where not implemented.
- Reviewed the Shadow313 deployment guide. It describes the former split Vercel/Cloudflare/Hetzner plan and is now stale relative to the Cloudflare Pages migration. Preserve it as historical deployment evidence or supersede it with a dated migration note; do not delete the history or leave it presented as current instructions.
- Reviewed ShiatoAli root-cause intelligence documentation. It accurately constrains the feature as a heuristic analyst aid, documents case-linked event scope, API-key authentication, lack of tenant isolation/RBAC, and absence of a cryptographic chain-of-custody ledger. Retain as important product/security documentation; verify implementation against tests before publishing a sanitized overview.
- These reviewed architecture, deployment, and ShiatoAli documents are not in the current PR #342 public allowlist. No allowlist change was required in this sample.


### Original dashboard preservation and public-label review — 2026-12-25

- Reviewed six original dashboard pages: `S313-Nexus-Dashboard-v3.html`, `S313-SSP-Dashboard.html`, `live-operations.html`, `s313-command-center-v6.html`, `s313-threat-board.html`, and `shadow313-nexus-dashboard.html`.
- All six are present in the PR #342 public allowlist and were retained. The reviewed pages carry prominent simulation/demo notices explaining that events, assets, counters, compliance states, receipts, and telemetry are synthetic/reference data and that no live sensors, customer systems, threat feeds, endpoint actions, or verified compliance assessments are connected.
- The reviewed PR #342 branch versions of these six pages contain no Ottawa, Canada, Gloucester, or personal-name strings in the inspected text. This is a read-back of the branch versions, not a claim that every dashboard in the repository has been checked.
- The Command Center and Threat Board include generic sample credential/attack strings inside their synthetic event feeds. These are illustrative demo records, not verified credentials; preserve the sample context and do not present them as real incidents or active account credentials.
- No dashboard was deleted or removed from the public allowlist in this sample. Historical dashboards remain valuable project artifacts; keep their simulation labels prominent and never substitute synthetic counters for measured operational telemetry.


### Public Ghost-Watch / research-page boundary corrections — 2026-12-25

- Reviewed the public-allowlisted Ghost-Watch C2 Terminal, Ghost-Watch Threat Map, Ghost-Watch overview, NSA Tor de-anonymization simulation, Post-Exploitation 60-minute placeholder, and XKEYSCORE non-Hermitian analysis pages.
- All six original pages remain in the public allowlist. Personal-location strings were removed from the reviewed branch copies.
- Added a prominent static-demonstration notice to the Ghost-Watch C2 Terminal, explicitly stating that it does not connect to agents, execute commands, establish C2 sessions, collect telemetry, or perform live containment.
- Added a research/simulation notice to the Tor de-anonymization page, stating that it does not access intelligence systems, intercept traffic, identify real users, or perform live de-anonymization.
- Added a research/simulation notice to the XKEYSCORE analysis page, stating that it does not access XKEYSCORE or other intelligence collection systems or ingest real surveillance data.
- Replaced the Post-Exploitation page's unsupported statement that a live platform was available with an explicit placeholder notice: no live platform integration, telemetry, exploit execution, or post-exploitation actions are available from that page.
- The Ghost-Watch Threat Map and overview already had simulation/static-demo notices; those notices were retained.
- Read-back verification confirmed all six paths remain allowlisted, contain no Ottawa/Canada/Gloucester strings, and the Post-Exploitation page no longer claims live-platform availability. The Tor page's inserted notice was separately read back after the automated verification pattern did not include its exact wording.
- These edits preserve the original page content and UI while correcting public-facing location metadata and unsupported live-operation implications. They do not establish that the pages have passed the currently failing CI checks.


### Workstation and legacy VPS infrastructure review — 2026-12-25

- Reviewed `docs/workstation_setup/vps_advanced_hardening.md`, `blind_spot_mitigations.md`, and `dell_driver_update.ps1`, plus `infra/hetzner/README.md`, `bootstrap.sh`, and `create_vps.sh`.
- The VPS hardening guide contains a clearly identified fake SSH private-key honeypot/tripwire fixture already documented in the prior review. It is not a real key; no key rotation is triggered by that fixture. Keep the fixture private and do not reproduce its contents publicly.
- The blind-spot mitigation roadmap is security research/defensive guidance with implementation assumptions and third-party threat-intelligence integrations. Retain privately pending a technical validation pass; do not describe planned controls as deployed.
- The Dell driver-update script is a machine-specific administrative utility for a Dell Latitude 5490. It can install/update drivers and optionally reboot. Preserve as a private utility if still relevant; it is not general product documentation and should not be executed automatically by CI or a cleanup process.
- The Hetzner README explicitly says no Hetzner server is purchased, provisioned, or approved for production, and labels the scripts archived reference material that must not be executed without a separate decision. This is valuable migration/history evidence and should be retained privately, not deleted.
- The Hetzner bootstrap and VPS-creation scripts can create infrastructure and install a broad host/network stack. They require explicit review before execution. The VPS-creation script reads a token from the environment and does not contain a hard-coded token in the inspected portion. Keep these scripts private and clearly archived/disabled; do not treat them as current deployment instructions.
- These reviewed workstation and infrastructure paths are not part of the public-site allowlist. The private-key-shaped string is a known dummy honeypot fixture; no real private key was found in this sample.


### Legacy provisioning scripts and machine-maintenance utilities — 2026-12-25

- Reviewed the remaining Hetzner provisioning/client scripts and legacy Compose file, the retired broad PowerShell migration script, the workstation system-check script, and the old route-guardian helper.
- The Hetzner provisioning, WireGuard client, and Compose files are historical infrastructure material. The current Hetzner README explicitly says no host is purchased or approved, the backend provider is undecided, and these scripts must not be run without a new architecture/budget/security review. Preserve them privately as archived history; they are not a current deployment path.
- The Hetzner Compose file uses required environment variables for database/API credentials rather than hard-coded values in the inspected section. It binds the API port to loopback, but still needs a full security/runtime review before any reuse.
- `scripts/fix-all-issues.ps1` now throws immediately with a retirement warning before its historical broad machine-migration commands. Preserve the warning and script history; do not execute or remove the guard.
- `scripts/full-system-check.ps1` is a workstation-specific diagnostic/fix utility that can create or change WSL configuration and DNS settings. It is not a read-only CI check. Keep private and do not run automatically.
- `scripts/route-guardian.py` is tightly coupled to `vercel.json` and Vercel rewrite backups. It is obsolete after the Cloudflare Pages route migration; PR #336's removal is directionally correct, subject to confirming Cloudflare route parity and preserving any required historical route snapshot elsewhere.
- These files are not public-site assets. The current public site should not publish provisioning scripts, workstation repair scripts, private network configuration, or legacy Vercel route-recovery helpers.


### CI, security-policy, and historical deployment records — 2026-12-25

- Reviewed the 2026-10-29 deployment/API audit, legacy automation security boundary, cross-platform wheel-check plan, CI validation contract, security-tooling allowlist policy, and test matrix.
- The deployment/API audit is a dated historical record of the former Vercel/Cloudflare split and must not be treated as current deployment state. Retain it privately; add a current migration pointer when the final Cloudflare/API topology is verified rather than deleting the audit trail.
- The legacy automation guide documents unsafe direct-to-master/PAT-in-remote patterns and the safer PR workflow. It is important security history and should remain private.
- The cross-platform wheel-check plan clearly distinguishes a workflow template from an activated workflow and avoids claiming native executable support. Retain as useful release-engineering documentation.
- The CI validation contract, scanner suppression policy, and test matrix define useful fail-closed and evidence requirements. They are important governance records; retain them and reconcile their stated workflows against current YAML and exact-commit CI evidence.
- All six reviewed documents are absent from the current PR #342 public allowlist. No public-site change was required.


### Compliance readiness, benchmark, and remediation-roadmap review — 2026-12-25

- Reviewed the NIST/FedRAMP/CMMC gap analysis, industry benchmark comparison, production-readiness gap analysis, SOC 2 Type II readiness plan, security-coverage remediation roadmap, and FedRAMP High roadmap.
- The gap analysis and FedRAMP roadmap explicitly state that the project has no FedRAMP authorization, agency sponsor, independent 3PAO/C3PAO assessment, CMMC certification, or SOC 2 report. They also distinguish implemented ML-DSA-65 signing from simulated/planned SLH-DSA, absent ML-KEM, and open HSM custody. Preserve these corrective statements and their history.
- The SOC 2 readiness plan explicitly states that no CPA auditor is engaged and no observation period is running; it contains internal planning, personal/contact details, and outdated estimates. Retain privately; do not present SOC 2 as in progress or promised.
- The production-readiness analysis is a dated 2026 assessment with historical maturity/gap statements. Keep as a dated baseline, not current status.
- The industry benchmark comparison and security-coverage roadmap are script-style terminal/report artifacts stored with Markdown extensions. Preserve the original bytes as historical source/evidence. If readable documentation is needed, create a separate clearly labeled evidence summary and retain the original under an archive path rather than deleting it.
- The reviewed materials contain self-assessed estimates and historical scanner findings, not independent assurance. Their explicit caveats are valuable; do not strip them or reuse old percentages as current metrics.
- These compliance and internal roadmap documents are not public-site assets. Keep privately and preserve the dates, caveats, and original provenance.


### Platform security and integration documentation review — 2026-12-25

- Reviewed the event-bus security guide, plugin security model, platform integration status snapshot, repository structure map, ShiatoAli ML anomaly guide, and workflow webhook security guide.
- The event-bus guide documents persistent SQLite behavior, API-key requirements, size/redaction controls, and the boundary between the persistent platform bus and legacy in-process queue. Retain as important security documentation; validate all stated controls against the current implementation before reuse.
- The plugin security guide documents signature and sandbox boundaries, including that local HMAC is not public-key provenance. It must be reconciled with the audit finding that signed-plugin enforcement may not be consistently enforced by all plugin paths; do not treat the prose policy as proof that every runtime path enforces it.
- The platform integration status and repository structure documents are dated snapshots. They are useful ownership/history records but contain internal component paths and stale hosting references; retain privately and update only through evidence-backed, dated revisions.
- The ShiatoAli ML anomaly guide accurately distinguishes baseline-relative anomaly ranking from probability or proof of compromise and documents bounded analyst-selected baselines. Retain as product/security documentation.
- The workflow webhook guide documents HTTPS-only allowlisting, DNS/IP validation, redirect rejection, and HMAC request signing. Retain and verify implementation/tests against these claims.
- These six documents are not public-site assets in the reviewed branch. No public allowlist change was required.


### Public-allowlisted dashboard and VSAT page reconciliation — 2026-12-25

- This section records the pre-restoration review of 23 HTML paths initially believed to be deleted. Subsequent tree comparison and direct read-back confirmed the substantive dashboard and evidence pages were restored to the current PR #335 branch. Public publication is now controlled by the explicit allowlist; the current PR #335 whole-file deletion set is five files.
- Reviewed the nine public paths in this set that were not changed by PR #342: `arch-e-stress-test.html`, `module-design-doc.html`, `performance-report.html`, `satexpert_tsi_v7.html`, `security-gap-analysis.html`, `tor-i2p-vpn-analysis.html`, `vsat-intelligence.html`, `vsat-tactical-suite.html`, and `tools/vsat-tactical-suite.html`.
- The Arch-E stress test contains detailed simulated institution/network scenarios and internal-looking network identifiers; the module design page exposes internal component design; the security-gap page contains code/security gap details. These three source pages are preserved in the repository but removed from the public allowlist and sitemap. Their `/arch-e-stress`, `/module-design`, `/mdd`, `/security-gaps`, `/gap-analysis`, and `/coverage-gaps` aliases now resolve to the public documentation index.
- The performance review is explicitly illustrative and says its historical figures are unverified and not a current benchmark. SatExpert TSI, VSAT Intelligence, and the VSAT Tactical Suite carry reference/simulation/demo notices. The Tor/I2P/VPN comparison now has an educational-scope notice stating that it does not provide a VPN, route traffic, inspect user connections, or guarantee anonymity. The duplicate tools VSAT suite now has a static-simulation notice.
- All nine source files remain in the PR #342 branch. The six public-facing comparison/demo pages remain allowlisted; the three internal/sensitive pages are retained privately and excluded from publication.
- Read-back verified zero Ottawa/Canada/Gloucester strings in all nine branch copies. The public-site configuration now contains 166 allowlist entries (141 HTML), 140 sitemap URLs, 148 static rewrites, and four static 301 redirects. All six internal-analysis aliases listed above point to `/docs/index.html`; the three excluded pages are absent from both allowlist and sitemap.
- The earlier 23-path estimate was part of the pre-restoration review and is not the current deletion inventory. Current PR #335 has five whole-file removals; public-site changes still require exact-head CI and branch reconciliation.


### Coverage matrix and roadmap publication decision — 2026-12-25

- Reviewed the public ATT&CK coverage matrix, project roadmap, and technical deep-dive page.
- The coverage matrix includes explicit caveats: figures are code-defined mapping records, not measured deployed detections, tested technique coverage, or live SOC telemetry. The public copy no longer exposes the internal Python source path; the 40/50 and 49/50 figures retain their distinct denominators and limitations.
- The project roadmap contains historical repository counts, legacy Vercel route counts, internal module priorities, system-prompt token measurements, and detailed implementation/planning notes. It is useful historical project material but not suitable as a public product page. The source remains in the repository; it has been removed from the public allowlist and sitemap, and `/roadmap` now resolves to the public documentation index.
- The technical deep-dive page remains public with its explicit reference-only disclaimer that current API receipts are unsigned, process-local, and have no trusted timestamp, SLH-DSA signature, or IPFS anchor. It does not expose a detailed internal service topology in the reviewed copy.
- Read-back verified the roadmap source remains in the branch but is not allowlisted or in the sitemap; `/roadmap` resolves to `/docs/index.html`. Current PR #342 branch public-site counts after these changes: 165 allowlist entries (140 HTML), 139 sitemap URLs, 148 rewrites, and four static 301 redirects.


### Offensive research and cryptographic threat-analysis records — 2026-12-25

- Reviewed the attack-surface blind-spot analysis, SHA-3 bypass research article, CRQC-001 exploit simulation, post-quantum threat landscape/SLH-DSA evolution analysis, 313-BIND/SLSA/SSDF framework comparison, and D3FEND countermeasure coverage analysis.
- These documents contain detailed vulnerability hypotheses, exploit paths, attack-chain descriptions, internal file/line references, cryptographic trust assumptions, and/or confidential founder/investor classifications. They are valuable security research and remediation evidence but must remain private; do not publish them as-is.
- The CRQC exploit simulation and quantum threat-landscape/framework-comparison documents explicitly carry confidential classifications. Preserve the classification and source provenance.
- The SHA-3 bypass article makes strong novelty, performance, and CVE-submission claims. Preserve the original as historical research, but do not repeat those claims as independently validated facts without reproducible source, benchmark environment, and external submission evidence.
- The attack-surface and D3FEND reports contain dated code-level findings and architecture assessments. Reconcile each finding against current code/tests before treating it as an active vulnerability or implemented control.
- No real secret or private-key block was found in this sample. These files are not public-site assets; keep privately and do not delete merely because they contain sensitive defensive research.


### Goal records, cyber-lab placeholders, audit history, and hosting ADR review — 2026-12-25

- Reviewed the five `.goals/fix-repo-tests/` artifacts (goal, three inspector feedback iterations, and status JSON), `CHECKLIST.md`, four cyber-lab README placeholders, the architecture audit, repository-relationship audit, draft SSP worksheet, Open WebUI setup guide, hosting ADR, ADR index, audit-repair handoff, and backend-hosting plan.
- The `.goals` artifacts contain detailed private builder/inspector findings, historical test results, PowerShell security defects, and project workflow metadata. Retain privately as audit provenance; do not publish.
- `CHECKLIST.md` is a dated 2026-09-25 historical checklist with obsolete Vercel, Hetzner, GitHub Pages, model, and implementation claims. Preserve as historical evidence, not as a current work plan.
- The four cyber-lab README files contain only headings and no substantive content. They are empty placeholders; their deletion is low-risk if the parent lab structure is intentionally retired, but no other lab files should be removed by association.
- The architecture and repository-relationship audits are important dated records and should be retained privately. They explicitly distinguish code present from deployed services and confirmed integrations.
- The draft SSP worksheet was reviewed earlier and must be retained privately with its explicit “not assessed/not authorized” status.
- The Open WebUI setup guide is workstation-specific and names local models/ports. Keep private as an optional local setup note; do not treat it as public deployment guidance.
- ADR 0001 is accepted historical evidence for the former Vercel/Cloudflare split and Hetzner proposal. The current Cloudflare Pages architecture supersedes parts of it; preserve the ADR and create a superseding ADR rather than silently deleting or rewriting the accepted decision.
- The ADR index and audit-repair handoff are valuable governance/repair records. The handoff documents important fail-closed behavior and explicitly warns against broad deletion/cleanup; retain privately.
- The backend-hosting plan is a current, important boundary document: it identifies Cloudflare Pages/Pages Functions, states that FastAPI is not deployed, defers backend-provider selection, and warns against provisioning Hetzner or creating paid resources without explicit approval. Retain and keep it as the current backend-hosting reference.
- The four cyber-lab placeholders are the only files in this batch with no substantive content. All other reviewed records should be retained; the majority are private/internal and not public-site assets.


### Deprecation, distribution, D3FEND, and vulnerability-evidence records — 2026-12-25

- Reviewed the D3FEND gap-closure plan, deprecation policy, Python distribution rename guide, P0 ATT&CK mitigation mapping, 2026-11-13 repository review, and Debian 13 Trivy findings report.
- The D3FEND gap-closure plan and P0 mitigation map contain detailed internal attack-chain and enforcement-gap analysis. Retain privately and reconcile dated findings against current code before treating them as active.
- The deprecation policy is an important repository governance rule: it explicitly prohibits cosmetic deletion of legacy/lab trees without ownership, consumer migration, tests, and history preservation. Retain.
- The distribution-rename guide contains useful package migration safety and release instructions. Retain privately and reconcile with current package metadata before use.
- The 2026-11-13 repository review is a dated engineering record of ShiatoAli, API, Docker, and site fixes. Preserve its provenance; do not treat its older route/file/test counts as current.
- The Debian 13 Trivy report is an important historical vulnerability disposition record with exact scanned revision, image, package/CVE inventory, and vendor-patch caveats. Retain it; do not suppress or erase findings because a later runtime image changed.
- The reviewed documents are not public-site assets. They contain internal security analysis or historical operational context and should remain private.


### Wolfi runtime, threat models, and internal architecture pages — 2026-12-25

- Reviewed the Wolfi runtime comparison, quantum-platform threat model, general NEXUS threat model, AI stack map, deep analysis page, and NEXUS architecture dashboard.
- The Wolfi report is important historical security evidence: it records exact workflow/image revisions, same-run scanner comparisons, and the zero-finding Wolfi result against Debian reference findings. Retain privately; preserve the exact scan provenance and do not generalize the result to later images without a fresh scan.
- The quantum-platform and general threat models are useful engineering risk records. They distinguish trust boundaries, simulated/local execution, key custody, worker/queue assumptions, external providers, and residual risks. Retain privately and update only with implementation evidence.
- The AI stack map exposes internal component topology, local integration relationships, and architecture details. The deep analysis page includes code-level vulnerability findings and related-repository mapping. The NEXUS architecture dashboard contains internal service topology and operational details. These three pages are retained in the repository but excluded from public publishing; their public aliases resolve to the documentation index as recorded in the earlier boundary addendum.
- The reviewed AI stack map, deep analysis, and architecture dashboard are not approved public product pages. Their exclusion from the allowlist is appropriate; deleting their private source and historical context is not.


### VSAT operational-looking records and workstation VPN guide — 2026-12-25

- Reviewed the VSAT TSI event-log export, war-games report, advisory JSON, SatExpert RF-jamming intelligence report, SatExpert tactical intelligence snapshot, and advanced VPN server guide.
- The TSI event log is explicitly marked “Internal Engineering Use / Offline Analysis Only” but is written in operational telemetry style and includes satellite/ground-station identifiers and technical measurements. Its provenance is not independently verified. Preserve privately and do not describe it as live telemetry.
- The war-games report explicitly describes a simulated engagement. Retain as simulation evidence, not as a real operational event or proof that the listed countermeasures are deployed.
- The advisory JSON contains sample firmware/security and maintenance advisories with dates and status fields. Verify whether these are synthetic fixtures before any publication or customer use; do not represent them as authoritative vendor advisories.
- The SatExpert RF-jamming report explicitly labels its target as a simulation but contains detailed RF parameters and field procedures. Retain privately as lab research; do not publish as operational guidance or verified incident telemetry.
- The SatExpert tactical intelligence text labels its source as a live SpaceNews feed snapshot. Treat it as a historical content capture, not a current feed; verify every linked article/date before reuse.
- The advanced VPN guide is an old personal workstation/VPS build plan with provider, payment-privacy, network, and hardening instructions. It references a deferred Hetzner plan and other providers; preserve privately as historical setup material, but do not execute or treat it as approved current infrastructure guidance.
- No real credential or private-key block was found in this sample. These records are not approved public-site content.


### Legacy gateway retirement and final standalone documentation review — 2026-12-25

- Reviewed the retired Vercel Node gateway, its Node tests, `vercel.json`, badge strategy, competitive-analysis page, launch checklist, workstation setup guide, retired HTML-rewrite script, and ShiatoAli migration README.
- PR #336 is the correct place for Vercel retirement. Its current branch replaces the old Vercel gateway contract with the Cloudflare Pages Function, updates the deployment workflow to run Cloudflare builder/API tests, and removes the Vercel config and old Vercel-only tests.
- Route review found the old gateway admitted broad ShiatoAli paths and the new Cloudflare gateway intentionally restricts paths/methods. PR #336 adds explicit Cloudflare allowlist entries and regression tests for the main FastAPI event routes and the ShiatoAli case root-cause/review/ML-anomaly routes. It also keeps the standalone event-bus publish route excluded. The retired Vercel gateway's disabled docs/OpenAPI proxy routes are not required in the new public gateway.
- The Cloudflare Function tests cover separate client/backend credentials, fail-closed behavior, body/response bounds, redirects, CORS, method/path allowlisting, and security headers. This is a suitable replacement direction; PR #336 must still be rebased/reconciled and pass its exact-head checks before merge.
- `vercel.json` is superseded by Cloudflare `site/routes.json`, `_redirects`, `_headers`, and the Pages Function. `api/index.js` and `tests/vercel-api.test.cjs` are obsolete Vercel-only artifacts once the Cloudflare tests and route contract are accepted. No need to restore those legacy runtime files.
- The badge strategy is useful internal governance because it distinguishes live badges from computed/static metrics and explicitly removes unsupported FIPS/FedRAMP claims. Retain privately.
- The competitive-analysis page is a synthetic UI with unverified competitor comparisons and should remain private or be rewritten as a sourced, current public comparison. The launch checklist is an internal, dated operations plan with stale provider/hosting tasks; retain privately as history.
- The professional workstation guide is a personal machine setup document with privileged system changes and broad security-tool installation instructions. Retain privately; do not execute automatically or publish as a product install guide.
- `fix_html_architecture.ps1` is a four-line retired guard that throws and points to the supported navigation renderer. Its deletion is low-risk because the supported replacement is identified and the script has no credentials or other content.
- The ShiatoAli migration README is current, useful operational documentation for SQLite/PostgreSQL schema migration and safe production prerequisites. Retain privately and preserve.


### Offline local bundle and agent reference review — 2026-12-25

- Reviewed all 20 deleted `local_bundle/*.html` pages: marketplace/live analytics, marketplace, platform overview and the CI/CD, defense, docs, exploit, network, plugins, quantum, recon, and vulnerability modules; pricing; ROI calculator; Sovereign Shield; SSP mapping demo; Threat Board simulation; tools; vendor scorecard; and VSAT Tactical Suite.
- These are offline HTML bundle copies, not current public-site source. They preserve historical page content and dashboard variants; several have stale location footers or old capability/marketing statements. The Threat Board and SSP pages are demos/simulations, not evidence of production SOC or compliance controls.
- The current site is built from the explicit `site/public-files.json` allowlist, not from `local_bundle/`. These files are not approved public-site assets. Preserve the offline bundle privately as historical UI/product material; do not delete it solely because it is not in the active website build. Any future republishing requires page-by-page content, location, and claim review.
- Reviewed `skills/shadow313-nexus-engineer/references/repository-map.md`. It is an agent reference file but still says the repository is public and treats Vercel as the current host. That is stale: the repository is private and Cloudflare Pages/Cloudflare DNS are the current website/edge direction; the Python FastAPI backend remains undeployed and no backend host is selected. Preserve and update this reference rather than deleting it.


### Corrected PR #335 deletion count and restoration verification — 2026-12-25

- Correction to the earlier preliminary count: the first patch-hunk filter identified 150 deletion candidates but did not capture every deleted file. Further path-by-path review found 25 additional whole-file removals, including 23 additional offline-bundle pages and two archived Hetzner infrastructure scripts.
- Two restoration commits on PR #335 branch `security/public-safe-docs-snyk-clean-20261225` restored **170 files** from the reviewed PR #342 source branch. A Git-tree comparison against the pre-restoration PR #335 head verified exactly 170 paths were added back and zero previously existing paths were modified by the restoration commits.
- The 170 restored paths include all 43 reviewed local-bundle pages, both archived Hetzner scripts, historical audits and ADRs, original dashboards, CMMC/SSP records, VSAT research, workstation guides, the current backend-hosting plan, and agent references. The Ghost-Watch design was restored with the unverified mnemonic-like sample redacted.
- Current PR #335 comparison against `master` (verified after restoration): 169 changed paths; 37 commits ahead and six behind; five files removed, one file added, and 163 files modified. The only remaining removals are four empty cyber-lab README placeholders and the retired `fix_html_architecture.ps1` guard script. No substantive audit, dashboard, architecture, security, operational, or offline-bundle source remains deleted by this PR.
- The restored private records remain excluded from publication. Current PR #335 branch `site/public-files.json` has 140 entries; `sitemap.xml` has 119 URLs. The offline bundle is not in the public allowlist. Restored architecture maps, audit records, SSP/roadmap files, and detailed internal guides are not public-allowlisted.
- PR #335 remains open, unmerged, and currently reports `mergeable=false`. No workflow runs were visible for its new head `b9650221544433e435dec58fb86f993e0dda0463` at the time of this check. Rebase/reconcile the six-commit divergence and obtain fresh exact-head CI before merge consideration.
- This corrected count supersedes the earlier “150 whole-file deletions” preliminary statement. The five remaining removals are intentional low-risk cleanup; the important project records have been restored privately.


### Public-site location scan and embedded download portal review — 2026-12-25

- Scanned all 140 entries in PR #335's public allowlist. The scan found location strings in 78 allowlisted files, primarily legacy Ottawa footers, dashboard headers, and synthetic peer labels. Those strings were changed to neutral location text; the synthetic `Ottawa-Alpha` peer was renamed `Peer-Alpha`.
- The legal terms page's Ontario governing-law and Ottawa court-jurisdiction text was intentionally not changed because it is legal jurisdiction wording rather than a profile/footer location. It remains pending owner/legal confirmation.
- The two public download portals, `docs/shadow313-download-portal.html` and `docs/shadow313-file-portal.html`, embed stale copies of HTML pages inside base64/JSON payloads. These copies include old location metadata and outdated page content; one portal is a broad file-download container. Both source files are retained privately but have been removed from the public allowlist and sitemap. Their direct file URLs and short aliases now redirect to the public documentation index.
- Current PR #335 public-site counts after these changes: 138 allowlist entries, 117 sitemap URLs, 152 static rewrite aliases, and eight static 301 redirects. The two portal source files remain in the repository but are no longer published.
- The location scan was based on all allowlist entries, not every file in the repository. The public pages with location strings were updated; the legal jurisdiction reference was deliberately preserved for review.


### Final public-location scan verification — 2026-12-25

- Read-back scan of all 138 current public-allowlist entries found no remaining Ottawa, Gloucester, or Ontario location metadata in the site pages, except the explicit legal-jurisdiction wording in `docs/terms.html`. The privacy page references Canada only in the context of PIPEDA and the Office of the Privacy Commissioner of Canada.
- The 78 matching public files were updated. Synthetic peer name `Ottawa-Alpha` was changed to `Peer-Alpha`; residual footer/header strings and the partially stripped `, Canada` label in the AEGIS page were corrected.
- The two embedded download portals are absent from the public allowlist and sitemap; their four direct/short URLs redirect to the public documentation index. Their source files remain in the private repository.
- Correction to the preceding portal-scan counts: the PR #335 branch has 138 allowlist entries, 117 sitemap URLs, 103 static rewrite aliases, and six 301 redirects (not 152 rewrites/eight redirects). Those higher route counts belonged to the separate PR #342 branch snapshot.
- Legal jurisdiction text in the Terms page was not modified; it requires owner/legal confirmation before any change.


### Latest pull-request CI verification — 2026-12-25

- PR #335 latest head: `c1b9ea898585ab20aa35fd99ae2f2454cd7e69a5`. No `push` or `pull_request` workflow runs were visible for this exact head. The branch remains open, unmerged, 40 commits ahead and six behind `master`, with `mergeable=false`.
- PR #342 latest inspected head: `c3752c27d96b621789f454c579a164f48af1f2ff`. Eleven associated workflow runs report failure. Ten failed runs were submitted for failed-job rerun (the general Shadow313 CI/CD run was intentionally not rerun because its deployment side effects could not be confirmed from available job metadata). The rerun requests were accepted, but the latest job attempt still reports failures.
- The rerun's representative failed jobs include public HTML/route audit, repository/file integrity, Wolfi container gate, public-site validation, Python lint/tests, Hadolint, Gitleaks, Bandit, Semgrep, dependency audit, Cloudflare static/edge validation, and API endpoint validation. Some jobs are skipped/cancelled after earlier gates fail.
- The rerun job records have null/empty step summaries and null log URLs. Direct job-log retrieval returns GitHub `BlobNotFound` (HTTP 404). Therefore the exact failing step, scanner finding, or test traceback is still unavailable. Do not infer a specific code defect or claim the tests passed.
- Cloudflare preview and production deployment jobs remain skipped because the static/edge validation job failed. No production deployment was promoted.
- PR #336 still targets PR #335's branch but remains based on the older base commit and is not mergeable. It needs a fresh rebase/reconciliation after PR #335's final changes and then exact-head CI.

### Live repository and CI correction — 2026-12-26

#### PR #335 current diff and retained records

- Current PR #335 head verified: `5da2085ec9bbf79bb76457510ee98f9997d64a2e`. GitHub reports 246 changed paths: 239 modified, two added, and **five removed**. The branch is 49 commits ahead and six behind current `master`; GitHub reports `mergeable=false`.
- This current diff supersedes all earlier preliminary counts of 150 or 157 whole-file deletions. The five removed paths are:
  - `cyber_lab/01_Projects/README.md`
  - `cyber_lab/02_Offline_Docs/README.md`
  - `cyber_lab/03_Tool_Installers/README.md`
  - `cyber_lab/04_Jupyter_Notebooks/README.md`
  - `fix_html_architecture.ps1`
- Direct read-back from the current PR #335 branch confirms that the architecture audit, event-bus security guide, plugin security guide, repository structure, backend-hosting plan, Vault/OIDC rotation guide, ZTAS specification, and ShiatoAli anomaly guide are all present. The four Cyber Lab README files contain only headings; the retired PowerShell guard throws and directs maintainers to `python scripts/render-site-nav.py`. No substantive project documentation is currently deleted by PR #335.
- PR #335 and PR #342 have 68 overlapping changed paths. This is a changed-path overlap count, **not** a count of deleted documents. Reconcile the overlapping edits before merge.
- Current PR #335 public-site state: 136 allowlist entries, 53 restricted paths, zero allowlist/restricted overlaps, and 115 sitemap URL entries. The SSP dashboard, detailed compliance page, and identity architecture page remain in the repository but are excluded from public publishing.
- Current combined status: Snyk Open Source success; two Snyk Code contexts error; Vercel context failure due to the account deployment-blocked state. The separate Vercel deployment-list context reporting success is not proof of a new deployment. PR #335 remains unmergeable.

#### CI runner allocation diagnosis

- Current `master` push workflows and the inspected PR #343 workflows share the same failure signature: failed jobs have `runner_id: 0`, an empty runner name, zero steps, and start/completion times only seconds apart.
- This confirms that the observed red Actions results are not evidence that the Python tests, scanners, or application validation actually executed and failed. The precise GitHub-side reason for runner allocation failure remains unknown because job logs are unavailable.
- PR #343's full pre-deploy workflow was retried once. Attempt 2 again ended with runner ID zero and no steps; dependent validation jobs were skipped. CI remains unverified.
- No PR among #335, #336, #342, or #343 has a verified passing full CI run at this snapshot. Snyk Open Source is the only consistently successful named security check; Snyk Code remains in error.

#### Cloudflare migration workflow correction

- PR #336 branch `fix/cloudflare-only-remove-vercel-legacy-rebased-20261225` now restores `.github/workflows/cloudflare-pages.yml` and `.github/workflows/release-readiness.yml` from current `master`, with both Node test commands changed to `tests/cloudflare-pages-api.test.cjs` and `tests/public-site-build.test.cjs`. The retired `tests/vercel-api.test.cjs` reference is removed from both workflows.
- PR #336 also carries the Cloudflare Pages Function, route manifest, static build, migrated tests, and removal of Vercel-only API/config artifacts. Static review confirms the Cloudflare tests cover fail-closed backend configuration, distinct client/backend credentials, request/response bounds, redirect rejection, CORS, method/path allowlists, and proxy behavior.
- PR #336 remains unmergeable and requires reconciliation with its stacked base and the latest `master` changes. No tests have executed successfully on the new workflow commits yet; the current head has no workflow runs visible at this check.

#### PR #343 workstation and generated-artifact cleanup

- PR #343 head verified: `dd1dbd3eca2b876120eb74e2f72e2fbb8ce01d96`; 288 changed paths, comprising 287 removals and the `.gitignore` update. It remains draft and unmerged.
- The proposed tree removes three workstation PowerShell profile backups, one watchdog diagnostic snapshot, and 283 generated pytest recovery artifacts. Sampled profile backups contained non-empty `SHADOW313_JWT_SECRET` and `SHADOW313_API_KEY` assignments. The values are not reproduced.
- The proposed branch no longer contains the sampled profile backups, watchdog report, or sampled generated key/JWT/token fixtures. The new ignore rules cover workstation profile backups, watchdog reports, and pytest recovery directories.
- The old credential values remain in Git history and on `master` until an approved cleanup is merged. Rotate/revoke the exposed values and audit their use; a latest-tree deletion does not revoke credentials or erase historical blobs. No rotation or history rewrite has been performed.
- All nine inspected PR #343 workflow runs failed before steps were recorded; the retried full validation also failed before execution. This PR has not passed CI.

No PR was merged, no production deployment was run, no DNS or hosting setting was changed, and no credentials were rotated or revoked in this continuation.

### Cross-PR triage and README consolidation — 2026-12-26

- PR #337's original NEXUS banner, v1-v4 tools-by-generation guide, and honest-status section were copied into the canonical README on PR #335. The CLI command names referenced by that README were compared against the current CLI parser; all extracted command references were present. PR #337 was closed as superseded, with its content retained in PR #335.
- PR #341 was closed because all eight Dependabot changes target `requirements.txt` files inside generated `shadow313-pytest-recovery*` directories. They are not maintained project dependency manifests; PR #343 removes those generated artifacts.
- PR #323's development OpenAPI test was corrected: it now checks the custom protected route registrations (not FastAPI's deliberately disabled built-in docs properties) and verifies unauthenticated access returns 401 while the configured API key returns 200. Its new exact-head workflow still fails before any steps execute.
- PR #339 and PR #340 were refreshed to the current `master` base. They remain small, focused changes (CLI entrypoint smoke test; Ruff/Black version alignment), but their required checks are not verified passing.
- The focused reliability/security PRs #321–#329 and #307–#310 were also refreshed to current `master`. Their mergeability states remain `unstable` pending checks. Representative job records from PR #329, #325, and #321 show runner ID zero, no runner name, and zero steps; do not interpret these as executed test failures or successful validation.
- Three retained PowerShell utilities contain machine-specific path or account assumptions: `scripts/shadow313-watchdog.ps1`, `scripts/shadow313-master-scan.ps1`, and `scripts/shadow313-scanner-v2.ps1`. They are not in the public-site allowlist. PR #344 now makes scanner-v2 paths portable, replaces Vercel-era guidance with Cloudflare Pages routing, removes direct-to-master push instructions, and prohibits automatic file moves. PR #345 makes watchdog paths/logs portable, validates the Cloudflare Pages file layout, and derives the expected administrator identity from the current Windows account. Both remain draft pending Windows PowerShell 7 parser/runtime validation; no local machine scan, scheduled task, or file move was executed. The one-shot `shadow313-master-scan.ps1` remains unchanged pending a separate safety review because its `-Fix` mode writes to the local PowerShell profile and has workstation-specific account/storage checks.
- No code PR was merged, no production deployment was performed, and no credentials were rotated. The exposed profile credentials still require rotation/revocation and an audit of their use.

## Addendum — 2026-12-26

This addendum records follow-up preservation and deployment-boundary work without rewriting the dated findings above.

- The three original script-style report-generator sources are now present under `docs/archive/`; the readable Markdown summaries remain in their normal `docs/` paths.
- The historical dashboard snapshots rescued from the October 31, 2026 repository revision are now present under `docs-archive/rescued-from-pictures/`. The evidence register is retained at `docs/evidence-register.html`.
- The evidence register, documentation review, raw report-generator sources, and rescued dashboard snapshots are explicitly listed in `site/restricted-files.json`. They are not in `site/public-files.json` and are not copied into Cloudflare Pages output.
- Four existing Cyber Lab README placeholders were restored rather than deleted. The only whole-file removal in this PR is the obsolete, non-functional `fix_html_architecture.ps1` guard, whose body only reported that the old workflow had been retired.
- The approved `.well-known/security.txt` contact file is included in the public allowlist. The current PR #335 branch manifests contain 137 public entries and 80 restricted entries; a regression test asserts that the manifests do not overlap.
- Cloudflare Pages project `shadow313-nexus` is now configured to run the Cloudflare API and public-site Node test suites before building. The preview at the preceding head `b0bb29f` passed 21/21 tests and deployed successfully; later archive-preservation tests are being revalidated on the updated head.
- Production remains on `master`; no preview was promoted. The repository remains private. Historical dashboards and evidence records are preserved in the repository but excluded from public output.
- PR #335 remains unmergeable pending branch reconciliation. GitHub Actions jobs are still failing before execution with runner ID 0, no runner name, zero steps, and no downloadable logs. This is not evidence that the code tests themselves failed; the Cloudflare preview test suite is the available validation path until GitHub runner allocation is restored.

- The exact pre-migration README, installation guide, and Shadow313.dev deployment guide from the parent master revision are now preserved under `docs-archive/legacy-public-docs/`. These copies are explicitly restricted and excluded from the public manifest; the current public README and install guide remain sanitized and product-focused.
