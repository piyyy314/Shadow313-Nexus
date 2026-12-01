# Goal: Fix repository test failures

## User Request

“continue fixing whole repo”

## Refined Goal

Find and fix failing automated tests across the repository by correcting the underlying behavior or tests that are wrong. Preserve unrelated work and avoid broad refactors. Run the repository's documented test suites and relevant lint and syntax checks, reporting any environment-dependent suite that cannot be run.

## Acceptance Criteria

- [ ] Criterion 1: All runnable repository test suites pass, including the complete Python suite and the test suites invoked by CI.
- [ ] Criterion 2: Relevant lint and syntax/compilation checks pass for changed code.
- [ ] Criterion 3: Existing unrelated worktree changes and untracked files are preserved and excluded from implementation commits.

## Scope Boundaries

**In scope:**

- Failures observed in repository-wide automated tests.
- Minimal production or test changes directly needed to resolve those failures.
- Running the documented Python, Node, and service-backed test suites where the environment permits.

**Out of scope:**

- Unrelated refactoring, feature work, or changes outside failing-test behavior.
- Editing or deleting pre-existing unrelated untracked files.
- Claiming environment-dependent tests pass when their required services or tooling are unavailable.

## Applicable Project Conventions

**Quality gate command:**

- `python -m pytest tests/ -q --tb=short`
- `python -m ruff check .`
- `python -m compileall -q shadow313 shadow313_sdk shadow313_platform nexus_toolkit`
- Run the repository's CI Node and PostgreSQL test suites when their prerequisites are available.

**Commit convention:**

- Conventional `type(scope): [B/I] description`, following repository `type(scope): ...` examples.
- Include the required role-specific `Assisted-by:` trailer and the repository-required Copilot `Co-authored-by:` trailer.

**Guidelines:**

- `CONTRIBUTING.md`
- `.github/workflows/shadow313-ci.yml`
- `pyproject.toml`

**Rules:**

- Add focused tests and run the test suite and Ruff, as documented in `CONTRIBUTING.md`.
- Preserve unrelated existing modifications and untracked files.
