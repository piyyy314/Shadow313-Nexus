# Roadmap

Honest status as of 2026-12-25. Items are targets, not commitments or
certification timelines.

## Now

- Restore GitHub Actions execution (issue #320): jobs currently fail before
  a runner starts, so no PR can prove tests pass in CI. This gates every
  merge decision.
- Re-run the test suite outside the sandbox/laptop with saved reports
  (JUnit/coverage artefacts tied to a commit) so claims become portable
  evidence.
- Retire the legacy GitHub Pages portal and finish the Cloudflare-only
  hosting cutover; configure MX/DKIM before publishing any `security@`
  contact.

## Next

- Decide the public/private exposure list for internal documents before any
  repository is made public again.
- Consolidate the overlapping CI workflows so a single PR does not fire
  dozens of jobs (private-repo Actions minutes).
- Extract and triage the remaining Office-agent session work into reviewed
  PRs with saved evidence.

## Later / research

- ML-KEM in the Python protocol: today ML-DSA-65 signing is implemented;
  an ML-KEM-768 + X25519 hybrid exists only as JavaScript session
  encryption in PR #329 (in review, not merged). No FIPS validation or
  external certification is claimed.
- Dependency and licence identity standardisation across the project
  repositories (issue #292).
