# Validate CI and prepare a release

1. Resolve the exact pull request, branch, and commit.
2. Inspect changed files, review comments, check suites, commit statuses, workflow runs, and job-level conclusions.
3. Classify each check as passed, failed, pending, skipped, cancelled, blocked, or not run.
4. Run relevant formatting, lint, type, unit/integration, dependency, secret, static-analysis, and build checks where available.
5. Confirm package metadata, build inputs, version, and user-facing release notes are consistent.
6. Keep deployment and production changes separate from source validation. Do not deploy, merge, or change production settings without explicit authorization.
7. If any required check is missing or failed, report the blocker and the evidence needed to resolve it.

A green aggregate does not erase a failed, skipped, or externally blocked required check. A source configuration file is not proof that a production release is live.
