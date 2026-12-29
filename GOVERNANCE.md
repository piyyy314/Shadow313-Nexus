# Governance

- **Maintainer:** Mohamad Matar (@piyyy314) is the sole maintainer and the
  only person who approves merges, releases, repository visibility changes,
  and public exposure of project material.
- **Pull requests are review-only until the maintainer approves merging.**
  Automated agents and reviewers may open PRs and push fix commits to PR
  branches; that is not merge approval.
- **Claims policy:** capability, certification, and test-result claims must
  be labelled as one of:
  - *verified* — reproduced from saved evidence (test reports, CI logs, or
    third-party evaluation) tied to a specific commit;
  - *sandbox/laptop-observed* — observed in a local or sandbox run without
    saved, portable evidence;
  - *target* — planned or aspirational, not yet implemented or measured.
  No claim may imply external certification (for example FedRAMP, CMMC, or
  SOC 2) unless a named external assessor has issued it.
- **Security-sensitive changes** (authentication, cryptography, secret
  handling, network exposure) require explicit maintainer review and
  regression tests. Fail closed where a check cannot be completed.
- **Licence:** MIT, see [LICENSE](LICENSE).
