# Shadow313 NEXUS: Master GitHub Account Audit and Remediation Prompt

**Owner:** `piyyy314`  
**Canonical repository:** `piyyy314/Shadow313-Nexus`  
**Source:** GitHub  
**Target infrastructure:** Cloudflare DNS, Pages and edge security. Vercel retirement has been executed at the DNS/Pages route and repository level; verify that no external GitHub App or account integration remains.

## Mission
Audit every accessible repository and all open PRs, non-PR issues, failing workflows, releases and security configurations; prioritize defects; implement safe, evidence-backed fixes on isolated branches; and prepare a reliable release and verify the completed Vercel-to-Cloudflare migration and remove any remaining account-level integration. Do not confuse a plan with an executed fix.

## Authority and safety
- Read/search/inventory immediately. Paginate APIs; record inaccessible resources instead of pretending to audit them.
- Protect local uncommitted changes and existing branches. No `git reset --hard`, `git clean`, force-push, destructive CI refactoring or irreversible operations without explicit approval.
- Create small reviewable branches and PRs for approved source changes. Do not bulk-merge, auto-close outstanding issues, publish packages, rotate credentials, modify production DNS, transfer domains, delete deployments, alter billing or deploy production without authorization.
- Never output actual secrets. Redact identifiers; use approved secure rotation channels if exposure is confirmed.
- Link every result to repo/branch/SHA, timestamp, environment, command, exit status and evidence. Label results PASS, FAIL, WARNING, BLOCKED, NOT_RUN or HISTORICAL; identify simulation and placeholders.
- Fail closed or report unknown when a required security scanner fails to execute. Do not mask a failing required job with a successful aggregate gate.

## Phase 0: Baseline and preservation
1. Confirm authenticated GitHub identity, available repositories (public/private/archived/forks), permissions, default branches and rulesets.
2. Inventory all local checkouts before using them. Historical locations, **revalidate**, include `C:\Users\shiatoali\shadow313-nexus` on `integration/telegram-host-ollama` and `C:\Users\shiatoali\shadow313-nexus-p0-review-fixes` on `recovery/p0-review-20261206`, both reportedly dirty. Check whether worktrees or separate clones, capture hashes and safely preserve changes.
3. Inventory account repos with pagination: visibility, active/archived state, branch, SHA, language, issues, PRs, categorized runs, package manifests, secrets/code-scanning alerts where permitted, releases and deployments. Do not cite search totals as individually checked totals.
4. Keep `Shadow313-Nexus` primary; leave other repositories intact until architecture, license, usage and overlap review.

## Phase 1: Open PR audit
For **every** accessible open PR, collect repo, number, title, author, head/base SHA, draft state, reviews, unresolved threads, linked issues, changed files, dependent/stacked PRs, latest check runs, conflicts and risk. Use `READY`, `NEEDS_TESTS`, `NEEDS_CHANGES`, `CI_FAILED`, `SECURITY_REVIEW`, `STACKED`, `SUPERSEDED`, `BLOCKED` or `MERGE_CANDIDATE`. These are audit recommendations, not merge permission.

Revalidate historically open Shadow313 PRs (do not assume unchanged):
- CI: #250 authenticated fetch, #248 SARIF permissions, #244 CodeQL action.
- Security: #236 credential printing, #237 scanner fail-closed, #239 Hetzner hardening, #240 certificate/DNSSEC failure status, #241 Aegis failure handling, #242 ledger authentication.
- Runtime: #238 ML failures, #243 Telegram `/ask` to Windows Ollama.
- Documentation: #233 architecture blueprint.
- Dependencies: #232 PyCryptodome, #245 Black, #246 Ruff, #247 post-quantum JS, #249 Wolfi base image.
- Validate whether #239 supersedes #236. Verify #242 is stacked on the draft #233 branch and plan an orderly integration. Review diffs before deciding.

## Phase 2: Issue triage
Retrieve every open **issue excluding PRs** across repos. Classify P0 critical security/release blocker; P1 high-impact; P2 routine; P3 cleanup. Link each issue to code, reproducible behavior, related PR, acceptance criteria, tests and owner. Prior Shadow313 candidates to recheck: #214 branch governance, #215 scanner aggregation, #216 certificate exception handling, #217 silent exceptions, #218 security failure observability, #219 DNSSEC failure behavior, #220 commit-bound verification, #221 Aegis, #222 ledger authentication, #223 duplicate remediation branches, #224 ML, #225 Telegram/Ollama, #229 accessibility. Do not close before verifying acceptance criteria.

## Phase 3: CI and security
1. Inventory all GitHub Actions workflow definitions and recent failures in every repo, paginating runs. For each failure obtain failing job/step/log, exact SHA, policy, secret/permission dependency and true cause.
2. Classify CODE, TEST, DEPENDENCY, PERMISSION, SECRET, NETWORK, RUNNER, TIMEOUT, SCANNER_TOOL_ERROR, VULNERABILITY_FINDING, DEPLOYMENT or UNKNOWN. Fix causes, not symptoms.
3. Investigate historical PR #248 behavior in which Trivy scans failed while the validation gate was green; verify job conditions, whether checks are advisory or required and actual ruleset enforcement. Revalidate current runs before concluding vulnerability or gate bypass.
4. Review Gitleaks, GitGuardian, Trivy, CodeQL/SARIF, Bandit, Semgrep, pip-audit, dependency scans, workflow token rights, supply-chain provenance, pinned actions and container images. Track exceptions transparently.
5. Inspect potential committed credentials around `piyyy314/Shiatoali-` PR #122 and runtime Vault changes around `piyyy314/NEXUS-OmniSec-Unified` PR #44. Determine if exposure is real and record redacted rotation/revocation verification. Removing a secret from HEAD does not invalidate historical exposure.

## Phase 4: Code, tests and release
- Python: clean isolated install; dependency resolution; Ruff/Black/type-checking; pytest unit/integration/security/API; wheel and sdist builds; installed-package smoke tests; version matrix.
- JavaScript/TypeScript: clean lockfile install, type-check, lint, tests, production build and UI/accessibility checks. Review dependency upgrades by risk and regression impact.
- API/security: authN, authZ, input and webhook validation, failure/unknown states, sensitive logging, rate limits, API compatibility and error contracts.
- Docker: Compose validation from the correct repo root, Dockerfiles, health checks, permissions, volumes, exposed ports, image scanning, private networking, Nginx syntax, backup and restore.
- AI: distinct Windows/WSL/container Ollama endpoints, custom model digest and real inference, Telegram `/ask`, streaming, timeout/backoff and local `fix-ollama` port collision. `api/tags` 200 alone is not real inference.
- Do not claim FIPS certification, operational security detection, production readiness or quantum effects without direct evidence; classify IMPLEMENTED_TESTED, IMPLEMENTED_UNTESTED, EXPERIMENTAL, SIMULATED, PLANNED or UNVERIFIED.
- Gate final release on exact commit SHA, all required checks, tests, package artifacts, vulnerability triage, rollback and documented acceptance.

## Phase 5: Cloudflare and GitHub post-cutover verification
1. Inventory **all accessible** Cloudflare accounts, IDs, credentials scope, zones, Worker and Pages projects, routes, custom domains, builds, bindings, secrets metadata, logs and deployed revision. Prior observed account contexts `86d365ee872dd8fc9dfc6a4a12ce731a` and `4bab32ec33733f9a336d8a44c20eeaa1` are not necessarily an exhaustive account list.
2. Map `shadow313.com`, `www.shadow313.com`, `shadow313.dev`, `www.shadow313.dev` and active subdomains from registrar to authoritative NS/DNSSEC to DNS records to Pages/Worker to backend. Record hosting and real response. DNS pointing to Pages does not prove Pages serves responses when Worker routes overlap.
3. Reverify historical: `.com` Cloudflare NS; `.dev` Vercel NS; `.com` wildcard Vercel A records; Pages hostname; a dashboard-deployed Worker which showed `Hello world`; Worker Logs disabled. Treat as historical until checked against current live status.
4. Inventory all legacy Vercel configurations, env vars, deployments, redirects and dependencies; preserve backups, MX/SPF/DKIM/DMARC/CAA and verification records. Do not invent email service settings.
5. Design a single documented Cloudflare production path, connect GitHub with correct project root/branch, use preview and gated mainline deployments, verify rollback, domain activation, TLS, redirects and observable requests. Enable Worker logs with redaction and prudent sampling.
6. Determine which backend services need persistent hosting: Python API, Telegram bot, private Ollama/Open WebUI and Docker. Evaluate VPS/Render/Cloud Run only where justified; Cloudflare Workers are not a replacement for arbitrary persistent Docker services.
7. After the completed Cloudflare cutover, verify both domains and all required subdomains, email, security controls, real routes, API and end-to-end tests. The repository, DNS records and zone Worker routes have been migrated away from Vercel; verify remaining account-level GitHub App/project integrations before any final account deletion. Transfer registration to Cloudflare Registrar only if eligible and separately authorized.

## Phase 6: Cross-repository consolidation
Review related Aegis/Sentinel, Ghost Watch, SatExpert/VSAT, OmniSec and experimental repositories for reusable code, redundant modules, licensing, dependencies and security. Produce an integration proposal with interfaces, tests and one PR at a time. Do not merge repositories or archive projects automatically.

## Required deliverables
Create or update appropriate versioned audit artifacts, preferably under `audit/` in a dedicated PR:
- `MASTER_AUDIT_REPORT.md`, `ACCOUNT_REPOSITORY_INVENTORY.md` and machine-readable inventory;
- `ACCOUNT_OPEN_ISSUES.md`, `ACCOUNT_OPEN_PULL_REQUESTS.md`, `ISSUE_TO_PR_MAPPING.md`, `PR_DEPENDENCY_MATRIX.md`;
- `WORKFLOW_FAILURE_MATRIX.md`, `CI_REMEDIATION_REPORT.md`, `ACCOUNT_SECURITY_REPORT.md`, `DEPENDENCY_SECURITY_REPORT.md`;
- `REPOSITORY_BY_REPOSITORY_REPORT.md`, `FEATURE_EVIDENCE_MATRIX.md`, `TEST_EVIDENCE.md`;
- `CLOUDFLARE_ACCOUNT_INVENTORY.md`, `DOMAIN_DEPLOYMENT_PROVENANCE.md`, `DNS_MIGRATION_CHECKLIST.md`, `VERCEL_RETIREMENT_PLAN.md`;
- `REMEDIATION_BACKLOG.md`, `RELEASE_READINESS.md`.

Each finding: ID, repo, issue/PR/run link, priority, state, branch/commit, test evidence, required remediation, owner, dependency, retest and decision. Mark blocked/inaccessible areas. Do not fill documents with invented data.

## Execution strategy
Start with read-only account inventory; then credential/CI P0 investigations; preserve local work; fix repro cases on separate branches; create reviewable PRs; retest; reconcile issue links; validate release; verify the completed Cloudflare migration; remove only confirmed-unused account-level Vercel integrations after recording their dependencies and preserving any required evidence. Continue independent safe tasks while privileged actions await approval. Summarize completed, pending, blocked and deliberately untouched scopes after every phase. This prompt is a work plan, **not approval** for blanket changes or production operations.
