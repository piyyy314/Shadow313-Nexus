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

- The 4,107 test count from the October 20 dashboard and 4,140 count from the October 28 dashboard are separate dated snapshots, not current CI results.
- The October 28 SSP snapshot reported 12/14 CRQC items closed, SLH-DSA deployed, ML-KEM-1024 active, IPFS-anchored receipts, and a FedRAMP Moderate category. Those were historical dashboard assertions, not independently validated evidence.
- The later December 18 verification corrected the current implementation status: ML-DSA-65 is implemented for ledger/trust-registry signing only; SLH-DSA receipts remain unverified/simulated; ML-KEM key establishment is not implemented; HSM custody remains open; and FedRAMP/CMMC are not assessed.
- The APT simulation's 44-second average is derived from eight synthetic event timings; it is not a production MTTD benchmark.
- The article's 0.2199 ms figure is an illustrative hash-chain recomputation timing, not a mean-time-to-detect measurement or a verified product vulnerability.

Do not overwrite these archival files when updating the current dashboards. Current pages should link to this archive and state their evidence date/status separately.
