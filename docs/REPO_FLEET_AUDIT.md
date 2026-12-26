# Read-only GitHub repository fleet audit

`repo_fleet_audit.py` inventories repositories owned by a GitHub user and their open pull requests. It reports fork/parent relationships, archived state, default branches, PR age, and optional branch metadata.

The tool is **read-only**. It does not merge, close, rebase, delete, push, change settings, or modify repository contents.

## Requirements

- Python 3.11 or later; standard library only.
- A GitHub token in `GH_TOKEN` is strongly recommended. Use a fine-grained token with read-only repository metadata and pull-request permissions for the repositories to include. Add **Contents: read** when using `--include-branches`, because GitHub requires that permission to list branches in private repositories. Without a token, only public repositories are visible and the unauthenticated API rate limit may be insufficient for a large account. A token-backed scan is still **token-scoped**: GitHub only returns repositories the token can access, and this tool cannot independently prove that every private repository is included.

## Run

```bash
export GH_TOKEN="<read-only-token>"
python scripts/repo_fleet_audit.py \
  --owner piyyy314 \
  --stale-days 30 \
  --workers 8 \
  --output repo-fleet-audit.json
```

Add `--include-branches` to include branch names, protection flags, and head SHAs. The JSON output contains account-level counts and per-repository open-PR details, including the PR head SHA and GitHub's mergeability state. A PR marked mergeable is not automatically safe to merge: review status checks, review comments, test evidence, ownership, and unique commits separately.

## Exit status

- `0`: inventory completed without repository-level API errors. This does not certify account-wide completeness.
- `1`: the account inventory failed or one or more repositories could not be scanned; inspect `inventory_error` and each repository's `error` field.

All requests use the fixed `api.github.com` origin; absolute URLs are rejected, response bodies and pagination are bounded, and concurrency is capped. Rate limits and transient network errors are retried with bounded backoff. An authenticated inventory failure is reported as incomplete; the tool never silently falls back to a public-only listing while claiming authenticated coverage.
