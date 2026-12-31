# Historical HTML snapshots

These files preserve the original Shadow313 NEXUS dashboard and research content, including historical figures, from the recorded Git revisions. Contact email links have been normalized to the current project address; historical narratives and sample data remain intact. They are archival source snapshots, not current operational status reports.

| Archive | Source revision | Preserved historical content |
|---|---|---|
| [S313 SSP Dashboard — 2026-10-28](S313-SSP-Dashboard-2026-10-28.html) | `9389182` | Original SSP narrative, CRQC counts, crypto inventory, interconnections, and reported 4,140-test footer. |
| [NEXUS Dashboard v3 — 2026-10-28](S313-Nexus-Dashboard-v3-2026-10-28.html) | `9389182` | Original dashboard text, CRQC/PQC labels, and embedded sample values. |
| [APT Simulation — 2026-10-28](s313-apt-simulation-2026-10-28.html) | `9389182` | Original eight event records, sample MTTD values, and simulated receipt data. |
| [NEXUS Dashboard — 2026-10-28](shadow313-nexus-dashboard-2026-10-28.html) | `9389182` | Original dashboard metrics and narrative. |
| [SHA-3 bypass article — 2026-09-25](blog-sha3-bypass-2026-09-25.html) | `4751c20` | Original article wording and original 0.2199 ms label. |

## Historical interpretation

- The October 28 NEXUS Dashboard v3 reported 2,071 tests; the SSP Dashboard reported 4,140 tests; and the October 20 dashboard reported 4,107 tests. These are separate dated dashboard snapshots, not current CI results.
- The October 28 SSP snapshot reported 12/14 CRQC items closed, SLH-DSA deployed, ML-KEM-1024 active, IPFS-anchored receipts, and a FedRAMP Moderate category. Those were historical dashboard assertions, not independently validated evidence.
- The later December 18 verification corrected the current implementation status: ML-DSA-65 is implemented for ledger/trust-registry signing only; SLH-DSA receipts remain unverified/simulated; ML-KEM key establishment is not implemented; HSM custody remains open; and FedRAMP/CMMC are not assessed.
- The APT simulation's 44-second average is derived from eight synthetic event timings; it is not a production MTTD benchmark.
- The article's 0.2199 ms figure is an illustrative hash-chain recomputation timing, not a mean-time-to-detect measurement or a verified product vulnerability.

Do not overwrite these archival files when updating the current dashboards. Current pages should link to this archive and state their evidence date/status separately.

## Pre-December 18 source set

A second archive set preserves **35 HTML files verbatim** from parent revision `b6145ac8df49ee4d4670fffa45b55fada06624e5`, immediately before commit `29c46307` ("fix(site): correct residual HTML crypto and metric claims"). The source set includes the main dashboards, APT simulation, PQC migration graph, threat board, homepage, tool pages, and the corresponding local_bundle copies.

Browse the [35-file pre-correction snapshot set](pre-2026-12-18/). These copies preserve the original text and embedded values for comparison. They are not current implementation claims and should not be copied back into live pages without reconciling them against source code, test artifacts, and the December 18 corrections.

## Curated public archive pages

Five December 17, 2026 pre-correction snapshots are also published through the reviewed static-site allowlist and linked from [the HTML archive index](index.html): SSP Dashboard, NEXUS Dashboard v3, APT Simulation, NEXUS Dashboard, and the SHA-3 article. The full 35-file pre-correction set remains preserved in the repository under `pre-2026-12-18/`; only these five selected pages are published as direct archive URLs.
