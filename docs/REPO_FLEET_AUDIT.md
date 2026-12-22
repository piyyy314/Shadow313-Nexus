# Read-only GitHub repository fleet audit

`repo_fleet_audit.py` inventories repositories owned by a GitHub user and their open pull requests. It reports fork/parent relationships, archived state, default branches, PR age, and optional branch metadata.

The tool is **read-only**. It does not merge, close, rebase, delete, push, change settings, or modify repository contents.

## Requirements

- Python 3.11 or later; standard library only.
- A GitHub token in `GH_TOKEN` is strongly recommended. Use a fine-grained token with read-only repository metadata and pull-request permissions for the repositories to include. Without a token, only public repositories are visible and the unauthenticated API rate limit may be insufficient for a large account.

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

- `0`: inventory completed without repository-level API errors.
- `1`: one or more repositories could not be scanned; inspect each repository's `error` field in the report.

Rate limits and transient network errors are retried with bounded backoff. The report records whether authentication was supplied so a public-only inventory is not mistaken for a complete private-repository scan.
