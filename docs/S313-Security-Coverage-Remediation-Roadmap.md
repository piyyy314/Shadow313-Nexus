# S313 NEXUS — Security Coverage and Remediation Roadmap

> **Classification: Internal security engineering. Historical scan snapshot — not current vulnerability status.**
>
> The original terminal/Python roadmap generator is preserved verbatim at `docs/archive/S313-Security-Coverage-Remediation-Roadmap-generator.txt`. This Markdown file summarizes its recorded findings and separates raw match counts from confirmed vulnerabilities.

## Historical scanner scope

The legacy scanner covered six configured rule groups (S-01 through S-06): silent exceptions, memory budgets, timing comparisons, input size, request timeouts, and secret-like assignments. The source document estimated this as approximately 15–20% of the vulnerability surface. That estimate is directional, not a measured percentage.

## Recorded scan counts and triage

| Category | Raw historical count | Triage recorded in the generator |
|---|---:|---|
| Path-traversal candidates | 75 | Only 3 were called out as genuine candidates; many others were intentional filesystem-scanning operations. |
| MD5 / weak-crypto occurrences | 162 | Most were identifiers or JA3 fingerprinting; a small number were in intentional vulnerable-demo code and required isolation. |
| Input-validation candidates | 6 | Minor candidates requiring review. |
| Token-like strings | 8 | All 8 were triaged as ML feature labels, not authentication credentials. |
| Synchronous HTTP in async contexts | 9 | Recorded as event-loop reliability risks; some paths had already been partially addressed. |
| Dependency CVEs | 63 across 13 packages | Historical package/version snapshot; not current after later dependency and Wolfi-runtime work. |

The generator also recorded zero matches in selected deserialization, injection, and race-condition checks. Those zeros are limited to the rules and scope used; they are not proof that those vulnerability classes are absent.

## Historical recommendations

- Add dependency auditing and retain machine-readable results.
- Run Bandit with tuned exclusions and reviewed findings.
- Keep secret scanning across full Git history.
- Use type checking on security-critical modules.
- Review filesystem path boundaries and asynchronous I/O.
- Separate intentionally vulnerable training/demo code from production modules.

## Current-state correction

The archived dependency versions and CVE counts must not be used as current remediation instructions. Current CI includes dependency auditing, Bandit, Gitleaks, Checkov, and Trivy checks. The December 2, 2026 runtime comparison reported zero Trivy findings for the Wolfi images in that run, while Debian comparison images retained 53/55 HIGH occurrences without vendor-fixed versions. Use the dated CI evidence and current dependency lockfiles for present-day decisions.

The old generator's projected 85–90% scanner coverage was a forecast, not a measured outcome. Do not state that coverage percentage as achieved.

## Revalidation procedure

For each retained candidate, record the exact source file and commit, confirm exploitability from an untrusted input, add a regression test, document false-positive disposition, and link the result to a CI run. Keep raw scan output separate from the Markdown interpretation.
