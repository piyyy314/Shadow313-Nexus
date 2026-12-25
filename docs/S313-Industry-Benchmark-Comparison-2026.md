# S313 NEXUS — Industry Benchmark Comparison (2026)

> **Classification: Internal research. Historical self-assessment, not an independent benchmark or certification.**
>
> The original terminal/Python report generator is preserved verbatim at `docs/archive/S313-Industry-Benchmark-Comparison-2026-generator.txt`. This file is the readable summary. The generator embeds assumptions and manually authored output; its claims are not a substitute for independently reproducible scans or external audit evidence.

## Historical measurements recorded

| Measure | Historical value | Evidence limitation |
|---|---:|---|
| Security Debt Score (SDS) | 3,262 → 0 | Applies only to the scanner's configured S-01–S-06 rules. It does not mean zero vulnerabilities. |
| Findings in the timing/secrets/exception categories | 18 total: 10 timing, 2 secret-like, 6 silent-exception findings | Historical scanner classification; later triage may downgrade naming-only matches and false positives. |
| Estimated pre-fix density | About 1.09 findings per 1,000 LOC | Based on an estimated 15,000–20,000 LOC scope and the 18/19 finding counts in the generator. |
| Post-fix density | 0 within the configured scanner rules | Not a comprehensive SAST, DAST, dependency, or manual-review result. |
| Fix interval | Less than 24 hours in the recorded sandbox session | Not a production change-management or deployment SLA. |
| OWASP SAMM maturity | 1.0 estimated | Self-assessment, not an external maturity review. |
| Scanner coverage | About 15–20% estimated | Directional estimate from the document, not a validated coverage percentage. |

## What the report got right

- It explicitly warns that SDS=0 is limited to measured categories.
- It identifies missing coverage for dependency vulnerabilities, injection, deserialization, path traversal, cryptographic misuse, and runtime testing.
- It distinguishes sandbox repair speed from production remediation timelines.
- It does not claim equivalence with SOC 2, ISO 27001, or a professional penetration test.

## Claims that must not be reused without new evidence

- “Top 5%” fix velocity and “better than industry median” conclusions are extrapolations from a small sandbox exercise.
- Industry prevalence percentages and sample sizes require source verification before external publication.
- “Zero injection findings” is not evidence of no injection risk when the scanner did not test injection.
- The 85–90% projected coverage after adding tools is a planning estimate, not measured scanner coverage.
- A zero SDS is not a clean bill of health.

## Current evidence boundary

Later CI records show Bandit, dependency auditing, Gitleaks, Checkov, and Trivy checks in the validation pipeline. December 2, 2026 container evidence distinguished the Wolfi runtime images from the Debian comparison images: the Wolfi images recorded zero Trivy findings in the run report, while the Debian comparison retained HIGH findings without vendor-fixed versions. Consult the current CI run and the evidence register rather than the old package-version recommendations in the archived generator.

## Revalidation checklist

1. Re-run the current scanner against the exact commit and retain machine-readable output.
2. Record the scanner version, rule set, file scope, exclusions, and false-positive triage.
3. Run dependency, SAST, container, secret-history, and dynamic tests as separate evidence sources.
4. Recalculate SDS from retained findings and state its scope.
5. Do not publish comparative rankings without a reproducible denominator and source citations.
