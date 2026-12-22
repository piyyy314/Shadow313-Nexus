# Shadow313 NEXUS: Repository Copilot Instructions

This repository is the primary Shadow313 NEXUS source repository. GitHub is the source of truth. Cloudflare Pages is the canonical public deployment. Vercel is retired from the active hosting path; do not reintroduce its gateway, config, or deployment workflow.

## Working rules
- Identify repository, branch, commit SHA, working-tree state, environment and applicable instructions before changing code.
- Preserve existing uncommitted work, review branches, tests and interfaces. Never force-push, reset, clean, delete or deploy production resources automatically.
- Work on isolated branches and make small reviewable changes with regression tests.
- Never infer passing tests, security guarantees, deployments, certifications, real detections or quantum capabilities from documentation alone. Mark simulated, experimental and unverified work explicitly.
- Never disclose secrets or raw credentials. Confirm actual exposure, rotate appropriately through authorized channels and retain redacted evidence.
- Treat scanner execution errors as failures or unknown states, never as clean results. Investigate skipped jobs and green aggregate gates alongside failing component checks.
- Document commands, results, versions, commit SHAs, evidence, limitations, and rollback plans.
- Do not merge, close issues, change production DNS, transfer registrars, change billing or deploy without explicit authorization and verification.
- Prioritize authentication, authorization, secret handling, release governance and CI security gates.
- Validate Python, API, Docker, Telegram, Ollama and frontend changes using their applicable project-specific commands and isolated environments.
- For DNS and deployment, inventory all Cloudflare accounts, Workers, Pages projects, routes, domain zones, registrar delegation, DNSSEC and email DNS before changing routing.
- Keep the private Windows Ollama and Docker environment separate from public edge infrastructure; never expose local admin ports without a reviewed security design.

For account-wide remediation tasks consult `docs/prompts/SHADOW313_MASTER_ACCOUNT_AUDIT.md`. For specialist audit work use `.github/agents/shadow313-auditor.agent.md`. These documents direct review and preparation; they do not authorize production mutations or blanket merges.
