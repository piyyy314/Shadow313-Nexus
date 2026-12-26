# Audit a repository

1. Confirm the requested repository, branch, current commit, and access scope.
2. Read the applicable contribution, security, and user-facing product guidance.
3. Inventory only the areas relevant to the requested task: application code, CLI, APIs, tools, tests, dependencies, and CI.
4. Search for secret exposure, private data, internal-only documents, stale references, unsafe defaults, and mismatched product claims.
5. Trace each finding to source evidence and affected tests.
6. Separate confirmed findings from suspicions and unknowns.
7. Rank findings by severity, impact, confidence, and smallest safe repair.

Report the inspected scope, exclusions, findings, checks already run, and next safe actions. Do not make changes during an audit-only request. Keep private repository layouts and internal operational material out of public documentation.
