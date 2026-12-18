# Release verification policy

## Required commit-bound evidence

A release candidate must be verified at an exact Git commit. The `Commit-bound release verification` workflow records the commit SHA, runner details, tool versions, installed Python packages, command logs, JUnit output, package-build results, and container-validation results. Evidence is uploaded even when the job fails.

A historical dashboard, documentation statement, or result from another commit is not release evidence for the candidate under review. Failures must remain visible and must not be converted to success.

## Required container-security check

The branch-protection check for container security is:

`Required Wolfi Container Security Gate / Required Wolfi container security scans`

It builds and scans the Wolfi production and full-NEXUS targets. Missing, invalid, HIGH-finding, or CRITICAL-finding reports fail closed. The aggregate check `Validation Gate — All Checks Must Pass` depends on the reusable container gate and treats failed, cancelled, or skipped container-gate results as failures.

`Compare Wolfi and Debian runtime images` is an evaluation workflow. It is not part of the required release gate and must not be used as evidence that the required Wolfi policy passed.

## Required regression contract

`tests/test_workflow_security_gate_contract.py` verifies that:

1. the aggregate gate depends on the reusable container-security gate;
2. the container gate cannot be accepted as skipped;
3. missing or invalid reports and HIGH/CRITICAL findings fail closed;
4. container evidence must be uploaded; and
5. the advisory runtime comparison is outside the required gate.

## Release decision

A release remains blocked until all required checks for the exact candidate SHA succeed and the retained evidence has been reviewed. Environment-dependent limitations must be recorded rather than hidden.
