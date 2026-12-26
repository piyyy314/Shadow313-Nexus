# Canonical Wolfi runtime — Debian baseline comparison

**Review date:** 2026-12-02  
**Validated workflow:** [Wolfi Python 3.12 Runtime Evaluation #46893661723](https://github.com/piyyy314/Shadow313-Nexus/actions/runs/46893661723)  
**Validated PR head:** `a14ce15480a65e871d23bc7c8bcd72b37be94112`  
**Tested PR merge ref:** `93c0390e382aa7489de9c9b812207887ca5b6934`  
**Merged master commit:** `4589925418bcaf2c46f2a3771aa11fed8b034bee`  
**Scanner:** Trivy v0.76.2; vulnerability and secret scanners; all severities  
**Wolfi base:** `cgr.dev/chainguard/wolfi-base@sha256:f451ed0bb366a673c00f8c785c525714aee443096c7e2376b7b98aa0b74c88d7`

## Executive result

The same-run comparison found **zero vulnerability and secret findings in both Wolfi images at every severity**. The Debian reference images retained 53 HIGH occurrences in the minimal production target and 55 HIGH occurrences in the full NEXUS target.

PR #209 promotes Wolfi into the canonical `Dockerfile` and all Docker Compose build paths. The former Debian Dockerfile is retained as `Dockerfile.debian` for comparison and rollback only. The old separate `Dockerfile.wolfi` evaluation file has been consolidated into the canonical Dockerfile to avoid drift.

The full Wolfi NEXUS runtime is 464.0 MiB versus 588.4 MiB for Debian full NEXUS (about 21% smaller). The minimal Wolfi production target is 83.9 MiB versus 152.6 MiB for Debian production (about 45% smaller).

## Same-run Trivy comparison

| Image | Size (MiB) | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN | Total occurrences | Unique CVEs | Affected packages | Secrets |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Wolfi production | 83.9 | 0 | 0 | 0 | 0 | 0 | **0** | 0 | 0 | 0 |
| Wolfi full NEXUS | 464.0 | 0 | 0 | 0 | 0 | 0 | **0** | 0 | 0 | 0 |
| Debian production reference | 152.6 | 0 | 53 | 80 | 84 | 9 | **226** | 100 | 44 | 0 |
| Debian full NEXUS reference | 588.4 | 0 | 55 | 102 | 152 | 10 | **319** | 154 | 59 | 0 |

These are package/CVE occurrences, not unique vulnerabilities. UNKNOWN findings are retained in the Debian inventory but are not asserted to be exploitable. All four images used the same Trivy version, scanner set, severity set, and workflow run. All four scans and SBOM-generation steps completed successfully.

## Runtime and migration validation

The Wolfi runtime passed all of the following in the same workflow run:

- Minimal production and full NEXUS image builds.
- Non-root execution as UID/GID 1000, preserving compatibility with existing Debian-created data volumes.
- `python` and `python3.12` command compatibility, including the exact Compose API command.
- Core and optional NEXUS Python imports.
- CLI `--version` and `--help`.
- Process/network utilities, Nmap 7.993, TCPdump, and a local Nmap TCP-connect scan.
- `--cap-drop=ALL` and `no-new-privileges` smoke test.
- Full NEXUS Python unit suite: **5,314 passed, 53 skipped, 1 warning**; coverage **60.37%**.
- Quantum-platform baseline: **63 passed, 10 skipped, 1 warning**; coverage **60.34%**, above the 60% gate.
- ShiatoAli schema migration and real PostgreSQL integration test.
- Reuse of a named volume first populated by the Debian image, then read and updated by Wolfi at UID 1000.
- Both Compose files validated; API/CLI/Telegram and PostgreSQL migration services built using the same canonical Wolfi Dockerfile.
- Actual `shiatoali-migrate` Compose service executed Alembic against PostgreSQL successfully.
- Compose API command started successfully and returned a healthy `/health` response.

## Nmap source provenance

Wolfi does not currently provide a suitable Nmap package recipe in the evaluated repository. The full NEXUS image builds upstream Nmap 7.993 from source and verifies the upstream tarball SHA-256 before compilation:

`270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59`

The CycloneDX SBOM explicitly records Nmap 7.993 as `pkg:generic/nmap@7.993`, with its upstream distribution URL and verified source digest. The latest Wolfi SBOMs contain 46 components for minimal production and 116 for full NEXUS.

## Canonical image and rollback boundary

- `Dockerfile` is the canonical Wolfi build file. Its `production` target is minimal; `nexus` is the full toolchain target; plain `docker build` resolves to the full runtime rather than the test image.
- `docker-compose.yml` and `docker-compose.postgres.yml` explicitly use `Dockerfile`, target `nexus`, including the ShiatoAli migration service.
- `Dockerfile.debian` is retained as a legacy reference/rollback baseline. It is not used by the default build or Compose stack.
- The Wolfi image is non-root and keeps the same UID/GID 1000 data ownership as the Debian image.
- No Vercel production deployment or external service migration is performed by this container change.

The Debian HIGH findings are not claimed to be fixed in Debian packages. They remain in the legacy baseline for comparison; the active default and Compose runtime now use the zero-finding Wolfi image after PR #209 was merged.

## Artifacts

The workflow run archives four Trivy JSON reports and four CycloneDX SBOMs:
- Wolfi production
- Wolfi full NEXUS
- Debian production reference
- Debian full NEXUS reference
