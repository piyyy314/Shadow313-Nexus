# Engineering and security gates

## General quality

- Confirm the repository and branch.
- Inspect relevant source, tests, and documentation.
- Preserve unrelated work.
- Support root-cause findings with evidence.
- Add regression coverage or explain why it is not appropriate.
- Re-read changed files and inspect the diff.
- Run relevant tests, lint, type checks, security scans, and builds where available.

## CLI and API

- Confirm parser/registration/handler/help/test consistency for CLI commands.
- Validate API inputs and outputs.
- Apply authentication and authorization appropriate to route sensitivity.
- Bound request sizes, execution time, retries, and resource use.
- Ensure errors do not leak secrets, prompts, stack traces, or provider credentials.
- Test unavailable integrations, malformed responses, timeouts, and authorization failures.

## User-facing pages and documentation

- Ensure navigation targets resolve.
- Keep product claims consistent with implemented behavior.
- Label demonstrations and synthetic data clearly.
- Verify responsive layouts, accessibility, and error/empty states.
- Keep public documentation focused on user-facing tools and concepts.
- Do not publish private infrastructure, internal architecture, repository maps, confidential assessments, or internal planning.

## CI and security

- Use least-privilege workflow permissions.
- Pin third-party actions or use a justified update policy.
- Do not expose secrets to untrusted pull requests.
- Keep dependency, secret, static-analysis, and test checks enabled.
- Report scanner quotas, outages, skipped scans, and unavailable integrations as blocked or incomplete—not passed.
- Do not weaken branch protection or required checks to force green status.
