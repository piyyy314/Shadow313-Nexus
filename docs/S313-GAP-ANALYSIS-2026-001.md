# Shadow313 / VANGUARD-313 — Compliance Gap Analysis
## NIST SP 800-53 Rev 5 | FedRAMP Moderate | CMMC Level 2

**Document ID:** S313-GAP-2026-001  
**Version:** 1.0 | **Date:** 2026-08-31 | **Classification:** Internal  
**Owner:** mohamad | **Location:** Ottawa, ON, Canada  
**Companion to:** S313-SSP-2026-001

> **Status sync 2026-12-18 (self-assessed, aspirational planning only):** Shadow313 NEXUS has **no FedRAMP authorization, no agency sponsor, no 3PAO/C3PAO assessment, no CMMC certification, and no SOC 2 report**. Any simulated 3PAO material in this repository is a rehearsal, not an assessment. NIST IR 8547 is final (2026-10-27): the classical algorithms it covers are **deprecated after 2030 and disallowed after 2035**. Current crypto reality: DW-1 real ML-DSA-65 (FIPS 204, via pqcrypto — not a FIPS-validated module) signs ledger/trust-registry entries; SLH-DSA is simulated/planned only, with no verified SLH-DSA receipts; there is no real ML-KEM key establishment; DW-2 HSM custody is open (keys are AES-256-GCM-wrapped, wrapping key in the OS keychain — not an HSM). Do not quote older figures in this document as current results.
> Coverage percentages and control counts below are the author's 2026-08-31 self-estimates, not assessed coverage.

---

## Executive Summary

Shadow313 NEXUS v4 documents **31 controls across 9 of 20 required NIST families** in the current SSP. Against the three applicable frameworks:

| Framework | Required Controls | Estimated Coverage | Gap |
|-----------|-----------------|-------------------|-----|
| NIST SP 800-53 Rev 5 Moderate | ~300 controls | ~23% | ~230 controls undocumented |
| FedRAMP Moderate | 323 controls/enhancements | ~18–22% | ~250+ gaps |
| CMMC Level 2 | 110 practices (14 domains) | ~38–45% | ~60–68 practices |

**Critical finding:** Any "~95% compliant" figure in older material reflected controls *within the 9 documented families only*, not the full baseline, and is withdrawn as a compliance claim. The primary path to any future authorization is **documentation, governance, a deployed boundary, a sponsor, and independent assessment** — none of which a self-assessment can substitute for.

---

## 1. NIST SP 800-53 Rev 5 — Entire Families Undocumented

These families have **zero documented controls** in the current SSP:

| Family | Required Controls (Moderate) | Risk Level | Notes |
|--------|------------------------------|-----------|-------|
| **AT — Awareness & Training** | AT-1, AT-2, AT-3, AT-4 | 🔴 Critical | No security awareness or role-based training program documented |
| **CA — Assessment & Authorization** | CA-1 through CA-9 | 🔴 Critical | No formal ATO, no CA-2 assessment, no CA-7 ConMon plan |
| **MA — Maintenance** | MA-1, MA-2, MA-4, MA-5, MA-6 | 🔴 High | No maintenance policy, no controlled maintenance tools |
| **MP — Media Protection** | MP-1 through MP-7 | 🔴 High | No media sanitization, no removable media controls |
| **PS — Personnel Security** | PS-1 through PS-8 | 🔴 High | No screening, no access agreements, no offboarding controls |
| **PL — Planning (partial)** | PL-1, PL-4, PL-8, PL-10, PL-11 | 🟡 Medium | PL-2 (SSP) satisfied; Rules of Behavior (PL-4) missing |
| **SA — System Acquisition** | SA-1–SA-10, SA-15, SA-22 | 🟡 Medium | SA-11 in POA&M; SA-9 (external services) critical for former hosting provider/Azure |
| **SR — Supply Chain Risk** | SR-1, SR-2, SR-3, SR-5, SR-6, SR-8, SR-11 | 🟡 Medium | New Rev 5 family — entirely undocumented |
| **PE — Physical & Environmental** | PE-1, PE-6 minimum | 🟢 Low | Largely cloud-inherited via former hosting provider/Azure; document inheritance |
| **PM — Program Management** | PM-1, PM-9, PM-10 minimum | 🟢 Low | Org-wide; not system-specific — document at program level |

---

## 2. NIST SP 800-53 Rev 5 — Gaps Within Documented Families

| Family | Implemented | Key Missing Controls |
|--------|-------------|---------------------|
| **AC** (5 of ~16 Moderate) | AC-2,3,6,12,17 | AC-1 (policy), AC-4 (info flow), AC-5 (sep. of duties), AC-7 (lockout), AC-8 (system use notice), AC-11 (session lock), AC-14, AC-18–AC-22 |
| **AU** (5 of ~9 Moderate) | AU-2,3,9,10,11 | AU-1 (policy), AU-4 (log storage), AU-5 (response to failures), AU-6 (review/analysis), AU-7 (reduction/reporting), AU-8 (timestamps), AU-12 (generation) |
| **CM** (4 of ~10 Moderate) | CM-2,6,7,8 | CM-1 (policy — POA&M), CM-3 (change control), CM-4 (impact analysis), CM-5 (access restrictions), CM-9, CM-10, CM-11 |
| **CP** (2 of ~10 Moderate) | CP-9,10 | CP-1 (policy), CP-2 (contingency plan), CP-3 (training), CP-4 (testing), CP-6 (alt storage), CP-7 (alt processing), CP-8, CP-11 |
| **IA** (3 of ~9 Moderate) | IA-2,5,7 | IA-1 (policy), IA-3 (device ID), IA-4 (identifier mgmt), IA-6 (authenticator feedback), IA-8 (non-org users), IA-11 (re-authentication), IA-12 |
| **IR** (3 of ~6 Moderate) | IR-4,5,6 | IR-1 (policy), IR-2 (training), IR-3 (testing), IR-7 (assistance), IR-8 (POA&M) |
| **RA** (2 of ~4 Moderate) | RA-3,5 | RA-1 (policy), RA-2 (categorization — partially done), RA-7 (risk response) |
| **SC** (4 of ~20 Moderate) | SC-8,12,13,28 | SC-1 (policy), SC-2 (application partitioning), SC-4, SC-5 (DoS protection), SC-7 (boundary protection), SC-10, SC-15, SC-17–SC-24, SC-39 |
| **SI** (3 of ~9 Moderate) | SI-2,3,10 | SI-1 (policy), SI-4 (monitoring), SI-5 (security alerts), SI-7 (integrity checking), SI-8 (spam protection), SI-12, SI-16 |

---

## 3. FedRAMP Moderate Baseline — Specific Gaps

FedRAMP adds parameter values and ConMon obligations on top of the NIST baseline. Estimated coverage: **~18–22% of 323 controls/enhancements**.

| Gap Area | FedRAMP-Specific Requirement | Priority |
|----------|------------------------------|---------|
| **CA-2 Security Assessments** | Requires 3PAO assessment — explicitly noted in SSP | 🔴 Blocking |
| **CA-5 POA&M Formalization** | POA&M must follow FedRAMP template format | 🔴 Critical |
| **CA-6 ATO** | Formal Authorization to Operate letter required | 🔴 Blocking |
| **CA-7 Continuous Monitoring** | Monthly vulnerability scans, annual assessments mandated | 🔴 Critical |
| **SA-9 External System Services** | former hosting provider, Azure AD, Azure KV, OpenAI, IPFS must all be formally assessed | 🔴 High |
| **AT-2 Security Awareness** | FedRAMP requires annual training with records | 🔴 High |
| **IR-8 IR Plan** | Full IR plan document, tested annually (in POA&M) | 🟡 Medium |
| **PT family** | FedRAMP Rev 5 elevated PT to baseline — document N/A with rationale | 🟡 Medium |
| **SR family** | Supply chain risk plan required — IPFS, OpenAI, former hosting provider, pyspx | 🟡 Medium |
| **AC-17(9) Remote Access** | FedRAMP mandates ≤15 min session timeout (verify AC-17 parameter) | 🟡 Medium |

---

## 4. CMMC Level 2 — Domain Coverage (110 Practices, 14 Domains)

Estimated coverage: **~38–45% of 110 required practices**.

> **Note:** C3PAO third-party assessment is mandatory for Level 2 certification — self-attestation is no longer accepted as of the December 2024 Final Rule.

| Domain | Practices | S313 Coverage | Gap |
|--------|-----------|--------------|-----|
| **AC — Access Control** | 22 | ~5 (AC-2,3,6,12,17) | 17 missing |
| **AT — Awareness & Training** | 3 | 0 | 🔴 3 missing |
| **AU — Audit & Accountability** | 9 | ~5 | 4 missing |
| **CM — Configuration Management** | 9 | ~4 | 5 missing |
| **IA — Identification & Auth** | 11 | ~3 | 8 missing |
| **IR — Incident Response** | 3 | 3 (IR-4,5,6) | ✅ Complete |
| **MA — Maintenance** | 6 | 0 | 🔴 6 missing |
| **MP — Media Protection** | 9 | 0 | 🔴 9 missing |
| **PE — Physical Protection** | 6 | 0 (cloud-inherited) | 🟡 Document inheritance |
| **PS — Personnel Security** | 2 | 0 | 🔴 2 missing |
| **RA — Risk Assessment** | 3 | ~2 | 1 missing |
| **CA — Security Assessment** | 4 | 0 | 🔴 4 missing |
| **SC — System & Comms Protection** | 16 | ~4 | 12 missing |
| **SI — System & Info Integrity** | 7 | ~3 | 4 missing |

---

## 5. Prioritized Remediation Roadmap

### 🔴 Priority 1 — Q4 2026 (Blocking for any authorization)

| Control Gap | Action | Effort |
|-------------|--------|--------|
| CA-2, CA-6, CA-7 | Engage a 3PAO; document ConMon plan | High |
| AT-1, AT-2, AT-3 | Create security awareness training program + records | Medium |
| PS-1 through PS-8 | Draft personnel security policy + access agreements | Medium |
| IR-1, IR-2, IR-8 | Formalize IR Plan document; schedule tabletop (in POA&M) | Low |
| DW-1: ML-DSA-65 | DONE 2026-12-18 for ledger + trust registry via pqcrypto (FIPS 204; not liboqs, not a FIPS-validated module); KATs/ML-KEM/binder persistence remain | High |

### 🟡 Priority 2 — Q1 2027

| Control Gap | Action | Effort |
|-------------|--------|--------|
| PL-1, PL-4, PL-8 | Rules of Behavior doc + system security architecture | Low |
| SA-1, SA-9 | External system service agreements; SA policy | Medium |
| MA-1, MA-2, MA-4 | Maintenance policy + controlled maintenance procedures | Low |
| MP-1 through MP-7 | Media protection policy + sanitization procedures | Low |
| SR-1, SR-2, SR-3 | Supply chain risk plan (former hosting provider, Azure, pyspx, IPFS) | Medium |
| CP-1, CP-2, CP-4 | Contingency plan document + test (BCP/DR) | Medium |
| DW-2: HSM key storage | HSM custody (vendor not selected/deployed; currently OS-keychain-wrapped keys) | High |

### 🟢 Priority 3 — Q2 2027

| Control Gap | Action | Effort |
|-------------|--------|--------|
| AU-1, AU-4–AU-8, AU-12 | Audit policy + log management enhancements | Low |
| CM-1, CM-3, CM-4 | Change control process; configuration mgmt policy | Low |
| IA-1, IA-3, IA-4, IA-8 | IA policy + device/identifier management | Low |
| SC-1, SC-2, SC-7 | SC policy + boundary protection documentation | Low |
| SI-1, SI-4, SI-5, SI-7 | SI policy + monitoring enhancements | Low |

---

## 6. Self-assessed strengths (not baseline determinations)

The following are self-assessed engineering observations. They do not establish that any NIST/FedRAMP/CMMC baseline is met or exceeded; only an independent assessor could determine that:

| Strength | Standard Requirement | Shadow313 Implementation | Exceeds By |
|----------|---------------------|--------------------------|-----------|
| **Post-Quantum Cryptography** | NIST IR 8547 (final 2026-10-27): covered classical algorithms deprecated after 2030, disallowed after 2035 | Real ML-DSA-65 (FIPS 204) ledger/trust-registry signing (DW-1); SLH-DSA simulated; no ML-KEM | Head start on signature migration only; not a baseline determination |
| **AU-9/AU-10 Non-repudiation** | Hash-based audit logs | ML-DSA-65-signed ledger (DW-1); SLH-DSA simulated; IPFS anchoring planned, not verified | Tamper-evident design; independent verifiability not established |
| **SI-2 Flaw Remediation** | Patch within 30 days | CI/scanner results vary by commit; see exact-commit CI | No fixed test total or zero-defect claim is made |
| **CRQC Migration** | IR 8547: deprecate after 2030, disallow after 2035 | DW-1 done; DW-2 HSM, ML-KEM, KATs open | Partial, self-assessed; no closed-item count claimed |
| **CMMC domains** | 110 practices | Self-estimated partial coverage (see §4) | No domain is claimed complete or certified |
| **Privacy** | Privacy controls | No privacy audit evidence | Not assessed; no PIPEDA claim |
| **CMMC Audit Packages** | Manual audit logs | S313-CMMC-AUDIT-v1 format (self-generated) | Not independently verified by any 3PAO/C3PAO |

---

## 7. Key Insight for Authorization Path

**The gaps are documentation, governance, deployment, sponsorship, and assessment — and some technical items (DW-2 HSM, ML-KEM, KATs) remain open.**

No claim is made that the cryptographic posture meets or exceeds FedRAMP Moderate or High technical requirements; that is an assessor's determination, and no assessor is engaged. What's missing:

1. **Policy documents** for each control family (AT-1, AU-1, CM-1, etc.) — these are 1–3 page documents, not technical implementations
2. **Training records** — AT-2 requires evidence of annual training completion
3. **3PAO engagement** — CA-2/CA-6 are process gates, not technical gaps
4. **Contingency plan** — CP-2 is a document, not a system change
5. **Personnel security** — PS controls are HR processes, not technical controls

**Effort to any FedRAMP readiness state:** not estimated. It depends on a deployed boundary, sponsor, assessment scope, and closing DW-2/ML-KEM/KAT gaps.

---

## 8. Document Control

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | 2026-08-31 | mohamad | Initial gap analysis |
| 1.1 | 2026-12-18 | maintainers | Honesty sync: IR 8547 final dates, withdrawn exceeds-baseline/test-count claims, no authorization/sponsor/3PAO |

**Next Review:** 2027-02-28 (semi-annual)  
**Companion Documents:** S313-SSP-2026-001.md, docs/crqc_attack_surface_analysis.md, docs/d3fend_mapping.md

---

*Gap analysis methodology: NIST SP 800-53 Rev 5 Moderate baseline (~300 controls), FedRAMP Rev 5 Moderate (323 controls/enhancements), CMMC Level 2 (110 practices per NIST SP 800-171 Rev 2). Coverage estimates based on documented controls in S313-SSP-2026-001 vs. full baseline requirements.*