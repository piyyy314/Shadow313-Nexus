# Container runtime comparison — Wolfi vs Debian Trixie

**Review date:** 2026-12-02  
**Repository revision evaluated:** `525ed43a1f35ce21e446d05539063dcff9149dd6`  
**Workflow run:** [Wolfi Python 3.12 Runtime Evaluation](https://github.com/piyyy314/Shadow313-Nexus/actions/runs/46788770789)  
**Scanner:** Trivy v0.76.2, vulnerability and secret scanners, all severity levels  
**Base image digest used by the evaluation:** `cgr.dev/chainguard/wolfi-base@sha256:f451ed0bb366a673c00f8c785c525714aee443096c7e2376b7b98aa0b74c88d7`

## Executive result

The minimal Wolfi Python 3.12 image built successfully, passed the non-root runtime smoke tests, and returned **zero Trivy vulnerability findings at all severity levels**. It is approximately **45% smaller** than the Debian production image.

The initial full Debian NEXUS baseline had 4 CRITICAL and 134 HIGH occurrences. PR #207 removed the four CRITICAL findings and reduced HIGH occurrences to 55 by removing unnecessary or mismatched runtime packages. The remaining Debian Trixie findings are still unresolved; this is not a completed full-image migration.

This does **not** mean the full NEXUS runtime has been migrated. Docker Compose still uses the Debian `nexus` target. The full Wolfi target remains a separate follow-up because it needs tested Nmap parity.

## Same-run comparison

| Image | OS | Size | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN | Total occurrences | Unique CVEs | Packages | Secrets |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Wolfi production | Wolfi 20230201 | 83.8 MiB | 0 | 0 | 0 | 0 | 0 | **0** | 0 | 0 | 0 |
| Debian production | Debian 13.8 | 153.4 MiB | 0 | 53 | 80 | 84 | 9 | **226** | 100 | 44 | 0 |
| Debian full NEXUS | Debian 13.8 | 691.6 MiB | 4 | 134 | 492 | 309 | 558 | **1,497** | 1,113 | 73 | 0 |

The counts are package/CVE occurrences, not unique vulnerabilities. Trivy's UNKNOWN findings are retained in the inventory but should not be interpreted as confirmed exploitable vulnerabilities. The same Trivy version, scanner set, severity set, and runner were used for all three images.


## Post-cleanup comparison (PR #207)

**Revision:** `a7e3643cac1a6e7f8a075690cc0035d261c5bc79`  
**Workflow run:** [Updated all-severity comparison](https://github.com/piyyy314/Shadow313-Nexus/actions/runs/46790725185)  
**Scanner:** Trivy v0.76.2, vulnerability and secret scanners, all severity levels

| Image | Size | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN | Total occurrences | Unique CVEs | Packages | Secrets |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Wolfi production | 83.8 MiB | 0 | 0 | 0 | 0 | 0 | **0** | 0 | 0 | 0 |
| Debian production | 152.6 MiB | 0 | 53 | 80 | 84 | 9 | **226** | 100 | 44 | 0 |
| Debian full NEXUS after cleanup | 588.4 MiB | 0 | 55 | 102 | 152 | 10 | **319** | 154 | 59 | 0 |

The full NEXUS SBOM now contains 170 components. Compared with the initial full NEXUS baseline, the package cleanup reduced total vulnerability occurrences by **78.7%**, HIGH occurrences by **59.0%**, and image size by **14.9%**. All four initial CRITICAL findings disappeared. No secret findings were reported.

The separate high/critical security gate reports **55 HIGH occurrences, 15 unique CVEs, 22 packages, zero CRITICAL, and zero findings with a Trivy FixedVersion**. The 55 HIGH occurrences consist of the original 53 Debian production occurrences plus two libpcap occurrences introduced by the Nmap/TCPdump runtime dependency. The gate passes without suppressing these unpatched findings; they remain visible as warnings and SARIF/JSON artifacts.

### Remaining libpcap findings

The two additional HIGH occurrences are [CVE-2026-0799](https://security-tracker.debian.org/tracker/CVE-2026-0799) and [CVE-2026-6554](https://security-tracker.debian.org/tracker/CVE-2026-6554) in Debian `libpcap0.8t64` 1.10.5-2. Trivy has no Debian Trixie `FixedVersion` for these findings. Upstream libpcap 1.10.7 includes fixes; the Wolfi package recipe currently provides libpcap 1.11.1. The full Wolfi target should use the Wolfi libpcap package rather than carrying the Trixie library forward.

### Package cleanup validated

- Removed `python3-dev=3.13.5-1`, eliminating the unintended Python 3.13 runtime/development packages and `linux-libc-dev` headers from the Python 3.12 image.
- Removed `libpcap-dev`; Nmap and TCPdump retain the required runtime library through package dependencies.
- Removed `bind9-dnsutils`, eliminating the BIND dependency chain associated with the four LMDB/libxml2 CRITICAL findings.
- Removed the attempted `ldnsutils` replacement after identifying CVE-2026-10846 in its `drill` utility; application DNS functionality remains in the existing `dnspython` dependency.
- Removed exact version pins from the NEXUS runtime packages and added an APT upgrade after installation.
- Added `procps`, `iproute2`, and `net-tools`, with fail-closed build assertions for `ps`, `ss`, `netstat`, `ip`, `nmap`, `tcpdump`, `whois`, and `ping`.
- Added the full `nexus` target to the scheduled/PR Trivy workflow, with JSON, SARIF, and CycloneDX SBOM artifacts.

## Wolfi runtime validation

The Wolfi image:
- Uses Python 3.12 and the same core project dependencies as the slim Debian production target
- Runs as UID/GID 65532, not root
- Passed imports for `shadow313`, PyYAML, Rich, and defusedxml
- Passed CLI `--version` and `--help` smoke tests
- Passed a writable application-data-directory test as the non-root user
- Passed `--cap-drop=ALL` with `no-new-privileges`
- Produced a CycloneDX SBOM containing 46 components

The base image is now pinned by digest in `Dockerfile.wolfi`. APK package versions are resolved from the Wolfi repositories at build time and recorded in the SBOM; the scheduled comparison should continue to detect changes.

## Full Debian NEXUS findings

The full `nexus` target is the Docker Compose target. Its scan reports 4 CRITICAL and 134 HIGH occurrences. All 138 CRITICAL/HIGH entries in this report have no Trivy `FixedVersion`.

### Four CRITICAL findings

| CVE | Package | Installed version | Debian tracker disposition |
|---|---|---|---|
| [CVE-2019-16224](https://security-tracker.debian.org/tracker/CVE-2019-16224) | `liblmdb0` | `0.9.31-1+b2` | Trixie no-DSA / minor; only reachable via attacker-supplied or corrupted LMDB database file |
| [CVE-2019-16225](https://security-tracker.debian.org/tracker/CVE-2019-16225) | `liblmdb0` | `0.9.31-1+b2` | Trixie no-DSA / minor; only reachable via attacker-supplied or corrupted LMDB database file |
| [CVE-2019-16227](https://security-tracker.debian.org/tracker/CVE-2019-16227) | `liblmdb0` | `0.9.31-1+b2` | Trixie no-DSA / minor; only reachable via attacker-supplied or corrupted LMDB database file |
| [CVE-2026-6653](https://security-tracker.debian.org/tracker/CVE-2026-6653) | `libxml2` | `2.12.7+dfsg+really2.9.14-2.1+deb13u3` | Trixie no-DSA / minor; fixed version is listed for forky/sid, not Trixie |

The Debian tracker severity/disposition differs from Trivy's NVD-derived CRITICAL rating for these issues. They remain unresolved package findings; this report does not suppress them or declare them fixed.

### Clear Dockerfile/package mismatches

The current `nexus` stage in `Dockerfile` installs `python3-dev=3.13.5-1` even though the application base is Python 3.12. This introduces a second Python runtime (3.13), its development packages, and `linux-libc-dev` into the image. The Trivy report attributes 23 HIGH occurrences to `linux-libc-dev`, with additional HIGH occurrences against the Python 3.13 runtime/development packages. This package is not required by the listed full-image pip dependencies, which use published wheels.

The same stage installs `libpcap-dev`, a development package, although the image is a runtime target. `nmap` and `tcpdump` require the libpcap runtime library; their package dependencies should supply it without retaining development headers.

The Dockerfile also pins exact versions for the NEXUS-stage tools. These pins can prevent the build from selecting newer repository security updates. The next Dockerfile remediation should remove unnecessary version pins and install current repository versions.

### Missing runtime tool dependencies

Repository code invokes `ps`, `ss`, and `netstat` in process/network inspection paths. The current NEXUS Dockerfile does not explicitly install the packages that provide those commands:
- `procps` provides `ps`
- `iproute2` provides `ss`
- `net-tools` provides `netstat`

The next Dockerfile remediation should add these tools and assert their presence during the image build.

### DNS utility review

The original full image installed `bind9-dnsutils`, which depends on `bind9-libs`; Debian package metadata lists `liblmdb0` and `libxml2` among the BIND library dependencies. Repository source search did not find direct `dig` or `nslookup` subprocess use; the project already installs `dnspython`. A first replacement with Debian `ldnsutils` was also rejected: `drill` in ldns 1.8.4-2 is affected by [CVE-2026-10846](https://security-tracker.debian.org/tracker/CVE-2026-10846), an off-path DNS response-poisoning flaw. Debian Trixie tracks this as no-DSA/minor; the fixed upstream version is ldns 1.9.2. Since repository code does not invoke `drill`, the NEXUS runtime now removes both BIND DNS utilities and `ldnsutils`, relying on the existing `dnspython` implementation for programmatic DNS operations. Operator workflows that require a shell DNS utility must be validated separately before deployment.

References: [Debian bind9-dnsutils](https://packages.debian.org/trixie/bind9-dnsutils), [Debian bind9-libs](https://packages.debian.org/trixie/bind9-libs), [Debian CVE-2026-10846 tracker](https://security-tracker.debian.org/tracker/CVE-2026-10846), [Debian ldns package tracker](https://security-tracker.debian.org/tracker/source-package/ldns).

## Migration boundary

The Wolfi image evaluated here is the minimal production target only. It does not yet replace the full `nexus` target used by Compose. The full target includes Nmap, tcpdump, whois, DNS utilities, and optional Python dependencies. The current search of Wolfi package recipes did not surface a native Nmap package recipe; full-target migration therefore needs a verified Nmap source build or a separately isolated scanner sidecar, plus runtime parity tests.

No production Dockerfile, Compose target, deployment, or running service was changed by this evaluation.

## Next remediation sequence

1. Remove the mismatched `python3-dev=3.13.5-1` package and unnecessary `libpcap-dev` from the Debian NEXUS runtime.
2. Remove exact package version pins so the Trixie repository can deliver current security updates.
3. Add `procps`, `iproute2`, and `net-tools`; add Docker build assertions for `ps`, `ss`, `netstat`, `nmap`, `tcpdump`, `whois`, and `ping`.
4. Confirm whether `bind9-dnsutils` is required by operator workflows; if not, remove it and re-scan LMDB/libxml2.
5. Add the full `nexus` target to the scheduled Trivy security workflow; the current scheduled scan covers only `production`.
6. Build and scan a full Wolfi NEXUS target only after Nmap and all optional dependencies have equivalent tested behavior.
7. Keep the current Debian NEXUS target until the full Wolfi target passes functional parity, SBOM review, and all-severity Trivy scanning.

## Artifacts

The workflow run archives the Trivy JSON reports and CycloneDX SBOMs for:
- Wolfi production
- Debian production
- Debian full NEXUS
