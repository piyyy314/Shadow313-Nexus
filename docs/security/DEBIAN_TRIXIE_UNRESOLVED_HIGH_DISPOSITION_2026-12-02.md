# Debian Trixie unresolved HIGH findings — disposition

**Review date:** 2026-12-02  
**Repository revision scanned:** `675a9811c22d96961a0cd69fe927124db7e5552c`  
**Workflow:** [Nightly Security Scan run 46793703081](https://github.com/piyyy314/Shadow313-Nexus/actions/runs/46793703081)  
**Artifact:** `trivy-nexus-sarif` (JSON, SARIF, CycloneDX SBOM)  
**Scanner:** Trivy v0.76.2; Debian 13.8; vulnerability and secret scanners

## Executive disposition

The retained Debian reference full-NEXUS scan contains **55 HIGH package/CVE occurrences**, representing **15 unique CVEs across 22 packages**. It reports **zero CRITICAL**, **zero HIGH/CRITICAL secret findings**, and **zero Trivy FixedVersion values** for these 55 occurrences.

The 55 occurrences consist of the 53 HIGH occurrences in the slim Debian production image plus two additional libpcap occurrences introduced by the Nmap/TCPdump toolchain in the full NEXUS image.

The Debian Security Tracker marks all 15 CVEs as vulnerable in Debian 13/Trixie. The Debian image is now retained as a reference/rollback baseline; the canonical production Dockerfile and Compose runtime are being moved to Wolfi. Some have fixes in unstable/Forky/Sid or upstream releases; two OpenSSL CVEs remain postponed/unfixed in the tracker. Therefore, the existing `apt-get update && apt-get upgrade` step is operating correctly but cannot install a Trixie fix that has not been published. Moving the production image to Debian testing/unstable or installing arbitrary cross-release packages is not an acceptable remediation.

## CVE-level inventory

| CVE | Occurrences | Source package / affected binaries | Installed version in scan | Debian Trixie disposition |
|---|---:|---|---|---|
| [CVE-2025-69720](https://security-tracker.debian.org/tracker/CVE-2025-69720) | 4 | ncurses: `libncursesw6`, `libtinfo6`, `ncurses-base`, `ncurses-bin` | `6.5+20250216-2` | Vulnerable; no-DSA/minor. Fix listed in unstable at `6.6+20251231-1`. |
| [CVE-2026-0799](https://security-tracker.debian.org/tracker/CVE-2026-0799) | 1 | libpcap: `libpcap0.8t64` | `1.10.5-2` | Vulnerable; no-DSA/minor. Fixed upstream in libpcap 1.10.7; Debian unstable fixed-version entry `1.10.7-1`. |
| [CVE-2026-107494](https://security-tracker.debian.org/tracker/CVE-2026-107494) | 3 | openssl: `libssl3t64`, `openssl`, `openssl-provider-legacy` | `3.5.9-1~deb13u1` | Vulnerable; postponed for a future update. Tracker currently lists unstable as unfixed. |
| [CVE-2026-119373](https://security-tracker.debian.org/tracker/CVE-2026-119373) | 1 | sqlite3: `libsqlite3-0` | `3.46.1-7+deb13u2` | Vulnerable; no-DSA/minor. Fixed upstream in SQLite 3.54.0; Debian Forky/Sid package is fixed. |
| [CVE-2026-119374](https://security-tracker.debian.org/tracker/CVE-2026-119374) | 1 | sqlite3: `libsqlite3-0` | `3.46.1-7+deb13u2` | Vulnerable; no-DSA/minor. Fixed upstream in SQLite 3.54.0; Debian Forky/Sid package is fixed. |
| [CVE-2026-119379](https://security-tracker.debian.org/tracker/CVE-2026-119379) | 1 | sqlite3: `libsqlite3-0` | `3.46.1-7+deb13u2` | Vulnerable; no-DSA/minor. Fixed upstream in SQLite 3.54.0; Debian Forky/Sid package is fixed. |
| [CVE-2026-124709](https://security-tracker.debian.org/tracker/CVE-2026-124709) | 3 | openssl: `libssl3t64`, `openssl`, `openssl-provider-legacy` | `3.5.9-1~deb13u1` | Vulnerable; postponed for a future update. Tracker currently lists unstable as unfixed. |
| [CVE-2026-16742](https://security-tracker.debian.org/tracker/CVE-2026-16742) | 2 | systemd: `libsystemd0`, `libudev1` | `257.13-1~deb13u1` | Vulnerable; no-DSA/minor. Fixed in newer systemd releases in Forky/Sid. |
| [CVE-2026-54369](https://security-tracker.debian.org/tracker/CVE-2026-54369) | 1 | acl: `libacl1` | `2.3.2-2+b1` | Vulnerable; no-DSA. Fix listed in unstable at `2.4.0-1`. |
| [CVE-2026-6554](https://security-tracker.debian.org/tracker/CVE-2026-6554) | 1 | libpcap: `libpcap0.8t64` | `1.10.5-2` | Vulnerable; no-DSA/minor. Fixed upstream in libpcap 1.10.7; Debian unstable fixed-version entry `1.10.7-1`. |
| [CVE-2026-76642](https://security-tracker.debian.org/tracker/CVE-2026-76642) | 9 | util-linux: `bsdutils`, `libblkid1`, `liblastlog2-2`, `libmount1`, `libsmartcols1`, `libuuid1`, `login`, `mount`, `util-linux` | `2.41.5-0+deb13u1` (login has epoch/version suffix) | Vulnerable; no-DSA/minor. Fixed in newer util-linux 2.42.4-1. |
| [CVE-2026-78408](https://security-tracker.debian.org/tracker/CVE-2026-78408) | 9 | Same util-linux binary package set | `2.41.5-0+deb13u1` (login has epoch/version suffix) | Vulnerable; no-DSA/minor. Fixed in newer util-linux 2.42.4-1. |
| [CVE-2026-78409](https://security-tracker.debian.org/tracker/CVE-2026-78409) | 9 | Same util-linux binary package set | `2.41.5-0+deb13u1` (login has epoch/version suffix) | Vulnerable; no-DSA/minor. Fixed in newer util-linux 2.42.3-1. |
| [CVE-2026-78410](https://security-tracker.debian.org/tracker/CVE-2026-78410) | 9 | Same util-linux binary package set | `2.41.5-0+deb13u1` (login has epoch/version suffix) | Vulnerable; no-DSA/minor. Fixed in newer util-linux 2.42.3-1. |
| [CVE-2026-9538](https://security-tracker.debian.org/tracker/CVE-2026-9538) | 1 | perl: `perl-base` | `5.40.1-6+deb13u1` | Vulnerable; postponed. Fix listed in unstable at `5.42.3-1`. |

## Interpretation and exposure notes

- **Trivy severity and Debian urgency are different taxonomies.** Trivy reports these package occurrences as HIGH. Debian currently classifies several as no-DSA/minor or postponed for Trixie. That difference is context for prioritization, not a reason to suppress the Trivy records.
- **util-linux:** the reported CVEs involve specific privileged mount/namespace workflows and configuration paths (for example, `nsenter --join-cgroup`, `X-mount.subdir`, and restricted bind-mount options). Keep container capabilities minimal, do not expose privileged mount helpers or host mount configuration to untrusted workloads, and do not treat these conditions as a substitute for patching.
- **OpenSSL:** CVE-2026-107494 and CVE-2026-124709 concern QUIC stream/connection handling and resource exhaustion. Avoid enabling QUIC server functionality unless required; this is defense-in-depth, not a package fix.
- **SQLite:** the three findings involve FTS5 or session/changeset code paths and crafted database/index content. Do not ingest untrusted database files or changesets without validation.
- **Perl Archive::Tar:** avoid parsing untrusted TAR archives through the affected Perl module until a fixed package is available.
- **libpcap:** the two additional full-NEXUS findings affect the Debian 1.10.5 package. The upstream fixes are in 1.10.7; the Wolfi package repository currently provides libpcap 1.11.1. The evaluation target uses Wolfi packages and Nmap's upstream bundled libraries rather than carrying Debian's old libpcap package forward.
- **ncurses, ACL and systemd:** do not remove these base/runtime libraries blindly. Their removal can break system utilities or ABI dependencies. Prefer a maintained base-image/package stream with fixed versions and verify runtime parity.

## Remediation decision

1. Preserve the existing Debian package refresh and the full Trivy JSON/SARIF/SBOM evidence.
2. Do not pin Debian Forky/Sid packages into a Trixie image, suppress the findings, or change scanner exit behavior to make the job appear clean.
3. The full Wolfi NEXUS evaluation is complete and merged in [PR #208](https://github.com/piyyy314/Shadow313-Nexus/pull/208). [PR #209](https://github.com/piyyy314/Shadow313-Nexus/pull/209) then promoted that validated runtime into the canonical Dockerfile and all Compose services, including the PostgreSQL migration overlay; PR #209 is now merged.
4. [PR #209](https://github.com/piyyy314/Shadow313-Nexus/pull/209) passed Debian-to-Wolfi named-volume ownership, UID/GID 1000 parity, the `python` command used by Compose, PostgreSQL overlay, actual Alembic migration, live API health, full tests, and all-severity Trivy checks. It was merged as `4589925418bcaf2c46f2a3771aa11fed8b034bee`.
5. If the canonical Wolfi build or Compose compatibility gates fail, revert the active Dockerfile/Compose selection to `Dockerfile.debian`; do not merge a partial migration. Continue scanning the Debian baseline and re-scan after every base-image or package change.

**Status:** the 53 HIGH production and 55 HIGH full-NEXUS occurrences remain unresolved in the retained Debian reference image; they are not claimed as fixed in Debian. The canonical Wolfi production and full NEXUS images both returned zero findings at every severity in the same-run comparison. PR #209 is merged; the active default Docker build and Compose runtime now use Wolfi. Debian remains available only for reference and rollback.

## Cross-image Wolfi evaluation — 2026-12-02

**Latest full comparison run:** [Wolfi Python 3.12 Runtime Evaluation #46893661723](https://github.com/piyyy314/Shadow313-Nexus/actions/runs/46893661723)  
**Validated PR head:** `a14ce15480a65e871d23bc7c8bcd72b37be94112`  
**Tested PR merge ref:** `93c0390e382aa7489de9c9b812207887ca5b6934`  
**Canonical runtime merge:** [PR #209](https://github.com/piyyy314/Shadow313-Nexus/pull/209), merged as `4589925418bcaf2c46f2a3771aa11fed8b034bee`  
**Scanner:** Trivy v0.76.2; vulnerability and secret scanners; all severities; same-run comparison.

| Image | Size | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN | Unique CVEs | Affected packages | Secrets |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Wolfi production | 83.9 MiB | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Wolfi full NEXUS | 464.0 MiB | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Debian production | 152.6 MiB | 0 | 53 | 80 | 84 | 9 | 100 | 44 | 0 |
| Debian full NEXUS | 588.4 MiB | 0 | 55 | 102 | 152 | 10 | 154 | 59 | 0 |

The Wolfi SBOMs contain 46 components for production and 116 components for full NEXUS. The full-NEXUS CycloneDX SBOM explicitly includes source-built **Nmap 7.993** as `pkg:generic/nmap@7.993`, with the upstream distribution URL and verified source SHA-256 `270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59`. This closes the source-built-binary provenance gap found in the first comparison run.

### Functional validation in the Wolfi environment

- Full NEXUS Python unit suite: **5,367 collected; 5,314 passed; 53 skipped; 1 warning**. Total coverage: **60.37%**.
- Quantum-platform baseline: **73 collected; 63 passed; 10 skipped; 1 warning**. Coverage: **60.34%**, meeting the 60% gate.
- Runtime checks passed for non-root execution, required Python imports, process/network utilities, Nmap 7.993, TCPdump, a local Nmap TCP-connect scan, and the NEXUS CLI.
- All workflow jobs on this PR revision passed: PR Checks, Shadow313 CI/CD, Full Pre-Deploy Validation, API Endpoint Validation, Public HTML/Route Audit, Vercel workflow, and the Wolfi comparison.

### Decision and remaining boundary

This is strong evidence that the Wolfi full-NEXUS runtime can replace the vulnerable Debian runtime without losing the tested Python/NEXUS toolchain. PR #208 completed the evaluation; PR #209 consolidated Wolfi into the canonical `Dockerfile`, made plain `docker build` use the full NEXUS runtime, and routed all Compose services—including the PostgreSQL migration overlay—through that same file. Its CI validated UID/GID 1000 compatibility with existing Debian volumes, the Compose `python -m` entrypoint, the actual Alembic migration, API health, full tests, and all-severity Trivy/SBOM scans. The canonical Dockerfile promotion is merged.

The Debian HIGH findings remain present and visible in the same-run artifacts. They are not marked fixed by the successful Wolfi scan; the zero-finding result applies only to the two Wolfi images.

