# Trivy Debian 13 vulnerability disposition

**Review date:** 2026-12-01  
**Evidence:** Nightly Trivy container report, image `shadow313-scan:nightly`, Debian 13.8 (Trixie), report generated 2026-12-01.  
**Scanned revision:** `cccd98f883a7cec62f0ff0c68d30c99e69bd6c52` (ancestor of the current `master` revision at review time).

## Result

The report contains **53 HIGH package/CVE occurrences**, covering **13 unique CVEs** across **21 Debian packages**. All 53 entries have an empty Trivy `FixedVersion`; the report contains **zero HIGH/CRITICAL Node or Python dependency findings**. These are package-level occurrences, not 53 distinct CVEs.

The Debian Security Tracker currently marks the affected Trixie package versions as vulnerable for the CVEs listed below. A package update via `apt-get update && apt-get upgrade` cannot remediate an advisory until Debian publishes a fixed Trixie package. The Dockerfile already runs that update/upgrade sequence in the production base stage. Do not import packages from Debian testing/unstable into the Trixie runtime or force a downgrade to an older security package merely to make a build pass.

## CVE-to-package inventory

| CVE | Affected package(s) in the scan | Debian Trixie disposition |
|---|---|---|
| [CVE-2025-69720](https://security-tracker.debian.org/tracker/CVE-2025-69720) | `libncursesw6`, `libtinfo6`, `ncurses-base`, `ncurses-bin` | Vulnerable; tracker notes no DSA/minor issue |
| [CVE-2026-107494](https://security-tracker.debian.org/tracker/CVE-2026-107494) | `libssl3t64`, `openssl`, `openssl-provider-legacy` | Vulnerable; fix postponed for a future update |
| [CVE-2026-119373](https://security-tracker.debian.org/tracker/CVE-2026-119373) | `libsqlite3-0` | Vulnerable in Trixie; fixed version listed for forky/sid |
| [CVE-2026-119374](https://security-tracker.debian.org/tracker/CVE-2026-119374) | `libsqlite3-0` | Vulnerable in Trixie; fixed version listed for forky/sid |
| [CVE-2026-119379](https://security-tracker.debian.org/tracker/CVE-2026-119379) | `libsqlite3-0` | Vulnerable in Trixie; fixed version listed for forky/sid |
| [CVE-2026-124709](https://security-tracker.debian.org/tracker/CVE-2026-124709) | `libssl3t64`, `openssl`, `openssl-provider-legacy` | Vulnerable; fix postponed for a future update |
| [CVE-2026-16742](https://security-tracker.debian.org/tracker/CVE-2026-16742) | `libsystemd0`, `libudev1` | Vulnerable; tracker notes no DSA/minor issue |
| [CVE-2026-54369](https://security-tracker.debian.org/tracker/CVE-2026-54369) | `libacl1` | Vulnerable in Trixie; fixed version listed for forky/sid |
| [CVE-2026-76642](https://security-tracker.debian.org/tracker/CVE-2026-76642) | `bsdutils`, `libblkid1`, `liblastlog2-2`, `libmount1`, `libsmartcols1`, `libuuid1`, `login`, `mount`, `util-linux` | Vulnerable in Trixie; fixed version listed for forky/sid |
| [CVE-2026-78408](https://security-tracker.debian.org/tracker/CVE-2026-78408) | `bsdutils`, `libblkid1`, `liblastlog2-2`, `libmount1`, `libsmartcols1`, `libuuid1`, `login`, `mount`, `util-linux` | Vulnerable in Trixie; fixed version listed for forky/sid |
| [CVE-2026-78409](https://security-tracker.debian.org/tracker/CVE-2026-78409) | `bsdutils`, `libblkid1`, `liblastlog2-2`, `libmount1`, `libsmartcols1`, `libuuid1`, `login`, `mount`, `util-linux` | Vulnerable in Trixie; fixed version listed for forky/sid |
| [CVE-2026-78410](https://security-tracker.debian.org/tracker/CVE-2026-78410) | `bsdutils`, `libblkid1`, `liblastlog2-2`, `libmount1`, `libsmartcols1`, `libuuid1`, `login`, `mount`, `util-linux` | Vulnerable in Trixie; fixed version listed for forky/sid |
| [CVE-2026-9538](https://security-tracker.debian.org/tracker/CVE-2026-9538) | `perl-base` | Vulnerable in Trixie; fixed version listed for forky/sid |

## Package versions in the Trivy report

| Package group | Installed version(s) |
|---|---|
| OpenSSL | `3.5.9-1~deb13u1` |
| SQLite | `3.46.1-7+deb13u2` |
| systemd / udev | `257.13-1~deb13u1` |
| util-linux family | `2.41.5-0+deb13u1` |
| ACL | `2.3.2-2+b1` |
| ncurses | `6.5+20250216-2` |
| Perl | `5.40.1-6+deb13u1` |

## Disposition and controls

1. **No blanket suppression.** Do not add these CVEs to `.trivyignore`, downgrade severity, or mark them remediated.
2. **Keep the nightly scan.** It rebuilds from current Debian repositories and will detect when a Trixie fixed package becomes available.
3. **Keep the CI distinction explicit.** Findings with a published fixed version remain blocking. CRITICAL findings remain blocking even without a fixed version. HIGH findings without a Trivy `FixedVersion` remain unresolved warnings and must be retained in the SARIF/JSON artifacts and Actions summary.
4. **Do not mix Debian suites.** Do not pull isolated packages from forky/sid into the Trixie runtime; that can create ABI and dependency inconsistencies.
5. **Review exposure before accepting residual risk.** The image runs the application as the non-root `shadow313` user, but this does not eliminate library-level, parser, or container escape risk. Avoid processing untrusted SQLite databases or archives unless the relevant application paths are sandboxed and resource-limited.
6. **Re-review on every nightly scan or Debian tracker status change.** Update this register when a fixed Trixie version appears, rebuild, and require a clean Trivy result for the affected package/CVE pairs.

## Important build note

A stale, non-master branch (`fix/pages-deployment-ownership-20261122`) has pinned `libssl3t64=3.5.7-1~deb13u3` and `libssl-dev=3.5.7-1~deb13u3`. Its Docker build fails because the current Trixie repository offers `libssl3t64=3.5.9-1~deb13u1`, while the pinned development package requires the older exact version. The current `master` Dockerfile does not contain those stale exact pins. Do not merge that branch as a way to remediate the Trivy findings.

## References

- [Debian Security Tracker](https://security-tracker.debian.org/tracker/)
- [Debian 13.8 release notes](https://www.debian.org/News/2026/20261121.en.html)
- [Nightly Security Scan workflow](../../.github/workflows/security-scan.yml)
