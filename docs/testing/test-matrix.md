# Testing and validation matrix

Last reviewed: 2026-12-01

## Test classes

| Class | Scope | Required evidence | Execution policy |
|---|---|---|---|
| Unit | Pure functions, detectors, adapters, parsers, crypto wrappers | Deterministic tests with controlled fixtures | Every pull request |
| API contract | Auth, validation, response schemas, error paths | HTTP tests against an isolated app/server | Every pull request |
| CLI | Help, argument validation, success/error exit codes | Invoked entrypoint, not only imported handlers | Every pull request |
| JavaScript PQC | ML-KEM, ML-DSA and SLH-DSA operations | Keygen/encapsulate/decapsulate/sign/verify and tamper rejection | Every pull request |
| Integration | PostgreSQL, Docker, local model provider and external adapters | Explicit service readiness and cleanup | Pull requests where feasible; scheduled/release runs otherwise |
| E2E/browser | Public site routes, forms, accessibility and responsive behavior | Playwright traces/screenshots and axe results | Scheduled and release runs until stable |
| Packaging | Wheel/sdist contents and installed entrypoints | Fresh virtual environment with repository root absent from import path | Every release candidate |
| Security | SAST, secrets, dependency, container and IaC scans | Tool exit status, finding count, suppression rationale | Every pull request and scheduled full scan |

## Baseline commands

Install development dependencies with: python -m pip install -e ".[dev]"

Run Python tests with: python -m pytest -q --ignore=tests/integration

Run compile checks with: python -m compileall -q shadow313 nexus_toolkit shadow313_sdk shadow313_platform

Run Ruff with: ruff check shadow313 nexus_toolkit shadow313_sdk shadow313_platform

Run Black with: black --check shadow313 nexus_toolkit shadow313_sdk shadow313_platform

Run MyPy with: mypy shadow313 nexus_toolkit shadow313_sdk shadow313_platform --ignore-missing-imports

Build distributions with: python -m build --no-isolation

The repository's full-tree lint, formatting and type baselines must be tracked separately from changed-file checks. Do not claim a full-tree pass while only changed files were evaluated.

## JavaScript PQC

From shadow313/v4/pqc_js run npm ci, npm test, and npm audit --omit=dev.

The package test runs the existing real-operation smoke suite. A successful test is evidence of the operations exercised in that runtime; it is not a formal FIPS certification or independent cryptographic validation.

## Skip and degraded-mode policy

- Every skip must state a concrete reason (unsupported OS, missing optional dependency, or explicitly opt-in external service).
- Missing dependencies must not be silently converted into passing tests.
- External-service tests must report not_run or blocked separately from passed.
- Security scans that hit quota, authentication, network, or service errors are incomplete, not clean.
- A detector that cannot initialize must return an explicit unavailable/error result, never an empty finding list that implies a clean scan.
- Track new skips and warnings against the baseline and review them in release readiness.

## Coverage policy

Coverage must be measured with pytest-cov. Set a numeric fail_under only after a reproducible baseline has been collected in CI and critical auth, cryptography, API, and detector paths have explicit tests. Do not choose an arbitrary threshold that can be bypassed by excluding untested packages.
