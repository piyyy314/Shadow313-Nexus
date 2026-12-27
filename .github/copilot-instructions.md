# Shadow313 NEXUS — Copilot Instructions

Use these rules when assisting with this repository.

## Working rules

- Confirm the repository, branch, commit, and relevant instructions before changing files.
- Inspect the relevant source, call sites, tests, and user-facing documentation before editing.
- Preserve unrelated work. Use focused, reviewable changes and regression tests.
- Never expose credentials, private keys, tokens, personal data, customer information, or confidential operational material.
- Do not add internal infrastructure diagrams, private implementation maps, compliance rehearsal records, internal threat assessments, or private planning notes to public-facing documentation.
- Keep the public README and guides focused on the product: tools, capabilities, concepts, installation, CLI usage, APIs, and responsible use.
- Distinguish implemented, experimental, simulated, planned, unavailable, and unverified capabilities.
- Treat scanner errors, skipped jobs, quotas, and provider outages as incomplete or blocked—not successful scans.
- Do not weaken security controls, skip meaningful tests, or bypass CI to make a check green.
- Use least-privilege permissions and protect untrusted pull requests from secrets.
- Do not merge, deploy, change production configuration, or mutate external services without explicit task-specific authorization.
- Re-read changed files, inspect the full diff, and report exact validation results and remaining blockers.

## Documentation boundary

Public Markdown and README files must explain user-facing tools and concepts. Keep private operational procedures, repository maps, internal architecture, credentials, security assessments, and deployment details out of public product documentation.
