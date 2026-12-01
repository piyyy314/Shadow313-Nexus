# Shadow313 NEXUS threat model

Status: initial engineering baseline  
Last reviewed: 2026-12-01

## Scope and assumptions

This model covers the local Python CLI/package, optional API, local databases, AI/model adapters, security scanners, plugins, browser/network integrations, CI/CD, and the public static website. It assumes authorized operation against owned systems, explicitly scoped client systems, or isolated lab targets.

It does not claim that every module has been independently penetration-tested or that optional cloud services are configured.

## Assets

- API keys, cloud-provider tokens, database credentials and signing keys.
- Source code, configuration, scan targets, findings and incident records.
- 313-BIND receipts, hashes, signatures and key metadata.
- Local model prompts, outputs, cached embeddings and training data.
- CI identities, repository write permissions, deployment tokens and release artifacts.
- Integrity and availability of detector, scanner and response results.

## Trust boundaries

1. Operator to CLI: command parsing, target authorization, local filesystem access and privilege boundaries.
2. CLI/API to plugins: plugin discovery, import execution, declared capabilities and dependency loading.
3. Application to external targets: DNS, HTTP, WHOIS, CVE feeds, cloud APIs and other network requests.
4. Application to AI providers: prompts and context may leave the host when cloud providers are enabled.
5. Application to persistence: SQLite/PostgreSQL records, migrations, backups and access control.
6. CI to repository/deployment: workflow tokens, third-party actions, artifacts and release publication.
7. Static frontend to API gateway: browser-visible inputs versus server-side credentials and backend allowlisted routes.

## Principal threats and required controls

| Threat | Impact | Required controls |
|---|---|---|
| Secret leakage | Account compromise, unauthorized access | Environment/secret store, no browser exposure, secret scanning, rotation |
| SSRF or unsafe URL fetch | Internal service access or data exfiltration | Scheme/host allowlists, DNS/IP validation, redirect controls, egress restrictions, timeouts |
| Malicious plugin or dependency | Code execution and data theft | Explicit trust, pinned dependencies, review, least privilege, isolated execution |
| Scanner false-negative on failure | Undetected compromise | Explicit success/error/partial status and tests for unavailable dependencies |
| Unsafe SOAR/containment action | Service disruption or data loss | Dry-run default, approval gates, scoped permissions, audit trail and idempotency |
| Weak provenance/key handling | Forged or unverifiable records | Standardized cryptographic APIs, protected private keys, key rotation, signature verification |
| CI supply-chain compromise | Malicious release/deployment | SHA-pinned actions, least privilege, protected environments, artifact attestations |
| Public-site information exposure | Source/config/secret disclosure | Explicit publish allowlist, link audit, secret scan, deployment artifact inspection |
| Prompt or data leakage to cloud AI | Exposure of sensitive assessment data | Local provider default, explicit cloud opt-in, data minimization and provider disclosure |
| Resource exhaustion | Denial of service | Input bounds, rate limits, execution budgets, timeouts and cancellation |

## Security invariants

- A scan failure is not a clean scan.
- No secret is embedded in browser-delivered JavaScript or static build output.
- Network fetches must reject unsafe schemes, private/reserved destinations where not explicitly required, and untrusted redirects.
- Active testing and response actions require authorization and explicit scope.
- Destructive or containment actions default to dry-run and require explicit operator approval.
- Test fixtures and placeholder credentials must be scoped and recognizable; never weaken global secret detection to accommodate them.
- Security findings are triaged with evidence; scanner output alone does not prove exploitability.
- External service quota or authentication failures remain visible as incomplete results.

## Residual-risk register

The 2026-12-01 repository audit identifies broad exception handling, Bandit medium/low findings, type debt, incomplete direct tests, and unverified external integrations. These remain open engineering risks until the specific code paths are fixed and tested. This document records intended controls; it is not evidence that all controls are already implemented.
