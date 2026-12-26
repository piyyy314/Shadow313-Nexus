# Evidence and reporting

## Evidence labels

- **OBSERVED** — directly returned by a tool, test, build, or file read.
- **DERIVED** — deterministically computed from observed evidence.
- **INFERRED** — reasoned from code or incomplete evidence; not directly verified.
- **PROPOSED** — suggested future action or unexecuted test.
- **BLOCKED** — a required check could not run because of a permission, quota, or external dependency.
- **NOT RUN** — no execution evidence exists.

## Report

### Scope
- Repository and branch:
- Commit:
- Areas inspected:
- Exclusions:

### Findings
| Severity | Status | Evidence | Impact | Action |
|---|---|---|---|---|

### Validation
| Check | Result | Evidence |
|---|---|---|
| Unit/integration tests | PASS / FAIL / NOT RUN | |
| Lint/type checks | PASS / FAIL / NOT RUN | |
| Security scans | PASS / FAIL / BLOCKED / NOT RUN | |
| Build | PASS / FAIL / NOT RUN | |

### Changes
- Files changed:
- Commit / pull request:
- Remaining risks:

Do not claim that all checks pass, a vulnerability is fixed, a feature is operational, or a release is ready unless the evidence supports that exact statement.
