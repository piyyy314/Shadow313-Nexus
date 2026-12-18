# FedRAMP High Authorization Roadmap

Current: FedRAMP Moderate Ready | Target: High ATO | Timeline: 18-36 months

## Phase 0 (Now-Month 3): Close DW-1 + DW-2 HSM + missing control families

DW-1 status (2026-12-18): real ML-DSA-65 (FIPS 204, via pqcrypto — not
liboqs; pqcrypto is not a FIPS-validated module) implemented for ledger
signing and the plugin trust registry, fail-closed, with HMAC retained
as a labelled co-signature/legacy path. Remaining DW-1-adjacent work:
NIST ACVP/KAT vectors, binder receipt key persistence, real ML-KEM-768
key establishment, OmniSec crypto sync. DW-2 (HSM custody) still open:
keys are AES-256-GCM-wrapped with the wrapping key in the OS keychain,
which is not an HSM.
## Phase 1 (Month 1-6): Pen test, all 20 control families, ConMon plan
## Phase 2 (Month 7-12): 3PAO assessment (Coalfire/Schellman) $150K-$400K
## Phase 3 (Month 13-24): DHS CISA agency sponsor -> ATO letter

## Honest recommendation: Get FedRAMP Moderate first (Q4 2027), then High in 2028.
## Your PQC posture already exceeds High cryptographic requirements.
