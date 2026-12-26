# FedRAMP Authorization Roadmap (aspirational, self-assessed)

> **Status sync 2026-12-18 (self-assessed, aspirational planning only):** Shadow313 NEXUS has **no FedRAMP authorization, no agency sponsor, no 3PAO/C3PAO assessment, no CMMC certification, and no SOC 2 report**. Any simulated 3PAO material in this repository is a rehearsal, not an assessment. NIST IR 8547 is final (2026-10-27): the classical algorithms it covers are **deprecated after 2030 and disallowed after 2035**. Current crypto reality: DW-1 real ML-DSA-65 (FIPS 204, via pqcrypto — not a FIPS-validated module) signs ledger/trust-registry entries; SLH-DSA is simulated/planned only, with no verified SLH-DSA receipts; there is no real ML-KEM key establishment; DW-2 HSM custody is open (keys are AES-256-GCM-wrapped, wrapping key in the OS keychain — not an HSM). Do not quote older figures in this document as current results.

Current status: **not FedRAMP-authorized at any level, not in the FedRAMP marketplace, no agency sponsor, no 3PAO engaged.** Earlier wording implying Moderate readiness or a PQC posture above the High baseline was a self-assessment without an assessor and is withdrawn. No timeline below is a commitment; phases only start if a sponsor and assessment budget exist.

## Phase 0 (prerequisites, unscheduled): close crypto/evidence gaps

DW-1 status (2026-12-18): real ML-DSA-65 (FIPS 204, via pqcrypto — not a FIPS-validated module) implemented for ledger signing and the plugin trust registry, fail-closed, with HMAC retained as a labelled co-signature/legacy path. Remaining: NIST ACVP/KAT vectors, binder receipt key persistence, real ML-KEM-768 key establishment (none exists today), SLH-DSA beyond simulation, OmniSec crypto sync. DW-2 (HSM custody) still open: keys are AES-256-GCM-wrapped with the wrapping key in the OS keychain, which is not an HSM.

NIST IR 8547 (final 2026-10-27) deprecates the covered classical algorithms after 2030 and disallows them after 2035. Having ML-DSA signing in the core is a head start on that transition; it is not a FedRAMP determination and does not substitute for the control baseline, ConMon, or an assessment.

## Phase 1 (only with sponsor + budget): readiness
Define authorization boundary, complete SSP/POA&M against the applicable baseline, penetration test, ConMon plan.

## Phase 2: independent assessment
Engage a FedRAMP-recognized 3PAO (none engaged; simulated 3PAO documents in this repo are rehearsals only). Cost/schedule unknown until scoped.

## Phase 3: authorization decision
Agency sponsor / authorizing official decision. No sponsor exists; no ATO letter should be expected or implied before this phase.

## Honest recommendation
Do not pursue or advertise FedRAMP readiness until there is a deployed system boundary, a sponsor, and assessment funding. Until then, describe this document as what it is: an aspirational, self-assessed planning note.
