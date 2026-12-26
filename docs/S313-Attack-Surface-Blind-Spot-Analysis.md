# S313 NEXUS — Attack-Surface Blind-Spot Analysis

> **Classification: Internal security research. Historical candidate list — not a current vulnerability scan.**
>
> The original shell/Python report generator is preserved verbatim at `docs/archive/S313-Attack-Surface-Blind-Spot-Analysis-raw.txt`. This Markdown file is the readable summary. The generator contains hard-coded report text; it does not itself execute the tests described in the report.

## Scope and evidence status

The historical report listed 14 candidate attack-surface gaps across four tiers: 3 Critical, 4 High, 4 Medium, and 3 Emerging. It did not include a run ID, commit SHA, complete reproduction artifacts, or test output. File paths and line numbers may have changed. Treat every item below as a hypothesis to revalidate against current master, not as a confirmed present-day vulnerability.

## Candidate findings

| ID | Tier | Area | Candidate risk | Suggested validation |
|---|---|---|---|---|
| BS-01 | Critical | Incident response command execution | Untrusted event fields may reach shell command construction. | Trace all command construction; require argument arrays and negative injection tests. |
| BS-02 | Critical | Webhook delivery | Configurable webhook destinations may permit server-side request forgery. | Enforce HTTPS, destination allowlists, DNS/IP resolution checks, and redirect restrictions. |
| BS-03 | Critical | IOC search storage | Dynamic query construction may permit SQL injection. | Review every query path and assert parameterized execution. |
| BS-04 | High | Log correlation | User-controlled or extensible regular expressions may cause catastrophic backtracking. | Bound pattern sources and execution time; add adversarial regex tests. |
| BS-05 | High | Beacon correlation | Ordinary string comparisons may expose timing differences for sensitive identifiers. | Identify whether values are secret/authentication material; use constant-time comparison where appropriate. |
| BS-06 | High | Threat-intelligence generation | Non-cryptographic randomness may be used in security-sensitive decisions. | Separate simulation randomness from security tokens, keys, and production identifiers. |
| BS-07 | High | File operations | File paths may not be confined to an approved base directory. | Review path provenance and add resolved-path boundary tests. |
| BS-08 | Medium | Alert configuration | A compromised configuration path may redirect or suppress alert delivery. | Protect configuration integrity and validate destinations at load time. |
| BS-09 | Medium | Deduplication | Per-source cooldowns may be bypassed by rotating source identifiers. | Test subnet-aware aggregation and global rate limits. |
| BS-10 | Medium | ML inference API | Detailed model scores may enable model extraction or threshold probing. | Review response detail, rate limits, and monitoring of repeated queries. |
| BS-11 | Medium | SOAR actions | Alert-derived parameters may influence privileged response commands. | Require typed parameters, argument arrays, authorization checks, and dry-run tests. |
| BS-12 | Emerging | Future LLM workflow | Untrusted log content may influence model instructions. | Keep system instructions separate, validate structured outputs, and require approval for actions. |
| BS-13 | Emerging | Python dependency supply chain | Dependency confusion or typosquatting may introduce malicious packages. | Pin hashes, use trusted indexes, and verify dependency provenance. |
| BS-14 | Emerging | Quantum-ML input handling | Adversarial input may distort experimental quantum-model outputs. | Validate input bounds and cross-check against classical detectors. |

## Priority summary

- **Critical candidates:** BS-01 through BS-03.
- **High candidates:** BS-04 through BS-07.
- **Medium candidates:** BS-08 through BS-11.
- **Emerging design risks:** BS-12 through BS-14. These were described as future or architectural concerns, not vulnerabilities demonstrated in the current codebase.

## Required revalidation

1. Recheck each cited module and line against the current commit.
2. Confirm whether the code path is reachable from an untrusted input.
3. Add a focused regression test before assigning severity.
4. Record the commit SHA, test command, output, and remediation PR.
5. Close or downgrade candidates that are stale, unreachable, simulation-only, or already fixed.

Do not publish the raw generator or its exploit examples as public product documentation. Keep the source and detailed triage in the private repository.
