# Repair a defect or implement a feature

1. Confirm the user requested a change and identify the exact repository and branch.
2. Reproduce the issue or establish a precise failing condition.
3. Record expected behavior, observed behavior, root cause, affected files, regression coverage, and non-goals.
4. Make the smallest coherent fix while preserving compatible interfaces.
5. Add or update tests for normal, invalid, and failure cases.
6. Update only user-facing documentation needed to explain the changed tool, concept, command, API, or setup.
7. Keep credentials, private data, internal architecture, and operational details out of examples and public docs.
8. Inspect the complete diff for unrelated changes, accidental deletions, generated artifacts, and secret leakage.
9. Run focused tests first, then broader relevant checks. Mark unavailable checks NOT RUN or BLOCKED.
10. Report exact files changed, validation results, remaining risks, and the commit or pull request.

Stop before mutation if repository identity is ambiguous, unrelated user work would be overwritten, or authorization is absent.
