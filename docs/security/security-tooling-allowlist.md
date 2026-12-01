# Security tooling suppression and allowlist policy

Last reviewed: 2026-12-01

## Policy

Suppressions are exceptions with evidence, not a mechanism to make a report green. Prefer fixing the underlying issue. Every suppression must be narrow, reviewable, attributable to a specific rule and path, and have an expiry or revalidation date.

## Required record

Each suppression must document the tool and rule identifier; exact file and line/scope; why the finding is a false positive or accepted residual risk; evidence such as a test, code path, threat analysis, or vendor advisory; compensating control; owner; and review/expiry date.

## Prohibited practices

- Global suppression of a rule to silence multiple unrelated findings.
- Excluding entire security-sensitive packages without documented scope.
- Treating a scanner quota, network, authentication, or parser failure as a successful scan.
- Allowlisting real credentials or production secrets.
- Disabling URL/SSRF, temporary-file, binding-address, or subprocess checks without a concrete analysis.

## Current audit triage

The 2026-12-01 audit reported 147 Bandit findings under the repository's configured skip set (56 medium, 91 low, zero high). These are triage candidates, not automatically exploitable vulnerabilities. Prioritize fixed temporary paths, unrestricted URL opening, and listeners bound to all interfaces. Record each disposition next to the finding or in a machine-readable scoped allowlist.

Potential secret findings must be classified individually. Test-only values should be generated ephemerally or marked through narrowly scoped fixture paths; production credentials must never be committed.

## Review

Review suppressions on dependency/tool upgrades and at least quarterly. Remove an exception as soon as the underlying code is corrected.
