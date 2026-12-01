# Shadow313 Quantum Platform — implementation plan

**Status:** Active subsystem build; local foundations implemented, provider and advanced-algorithm work remains gated  
**Repository boundary:** `shadow313/quantum_platform/` is separate from the existing NEXUS security-toolkit modules.

## Product requirements captured from the supplied Duck AI transcript

### Product principles
- Local-first operation with telemetry disabled by default.
- No network transfer unless the user explicitly selects a remote service or provider.
- Every execution produces an auditable provenance record.
- Simulation, hardware execution, cached results, and demonstrations must be distinguished in APIs and UI.
- No algorithm, provider, signature, CID, fidelity, or performance claim is marked implemented without executable tests and evidence.

### Core architecture
1. User interfaces: CLI first; IDE extensions and dashboard later.
2. Quantum Thought Engine (QTE): natural-language intent classification, algorithm selection, typed circuit plans, explainable decisions.
3. Circuit compiler/optimizer: transpilation, topology awareness, depth/gate budgets, optional noise modelling and error mitigation.
4. Job orchestrator: backend capability discovery, cost/queue-aware routing, retry budgets, cancellation, and durable job states.
5. 313 Temporal Binder: canonical SHA-3 payload commitment, ML-DSA-65 signature, timestamp convention, verification, and optional IPFS anchoring.
6. Backend adapters: local Qiskit Aer first; IBM Quantum, AWS Braket, Google/Cirq and custom providers as separately tested adapters.
7. Storage and secrets: local job persistence, OS keychain, explicit credential scopes, key rotation and export controls.
8. Optional asynchronous workers: FastAPI -> Celery -> Redis, enabled only with explicit configuration.

### Quantum algorithm catalogue
The transcript calls for Shor factoring, Grover search, QRNG, VQE, QAOA, BB84/QKD, VQC image classification, Quantum Phase Estimation, Quantum Walk Search, QSVM, HHL, Bernstein-Vazirani, and additional library entries. The initial registry contains 23 named algorithms. Only Bell-state preparation and simulator-based QRNG circuit generation are currently implemented in this first tranche; all other entries remain planned until their circuit, oracle/problem model, mathematical assumptions, resource bounds and known-answer tests exist.

### QTE verification requirements
- Never execute model-generated Python using `exec`, `eval`, shell commands, or unrestricted notebooks.
- Translate goals into typed, allowlisted circuit plans.
- Reject unsupported goals instead of fabricating outputs.
- Verify small instances using statevector/unitary checks and known-answer fixtures.
- Compare measured results against classical invariants where appropriate.
- Provide an explanation of algorithm selection, assumptions, qubit count, depth, gate count and backend constraints.
- Reject or flag circuits that exceed configured resource budgets.

### Backend and job requirements
- Aer is the local default and must work without cloud credentials.
- Remote providers are opt-in and must disclose data sent, provider, region, expected cost, queue estimate and cancellation behavior.
- Use durable states: queued, running, completed, failed, cancelled.
- Persist job identifiers and provider metadata; do not hold HTTP requests open while hardware jobs run.
- Enforce per-job timeout, shot, qubit, depth, batch and spend limits.
- Never silently fall back from a requested hardware backend to a simulator.

### 313 provenance requirements
- SHA3-256 over canonical payload and timestamp.
- ML-DSA-65 (FIPS 204; standardized Dilithium-family successor) public-key signature; no HMAC substitution.
- Verify signatures using a trusted public key where identity/authenticity is required.
- Timestamp suffix `...313` is a product convention only; it is not entropy, uniqueness proof, or cryptographic strength.
- IPFS anchoring is successful only after the node confirms a syntactically valid CID and retrieval/verification succeeds.
- Local-only mode stores records locally and must not claim a public anchor.

### Privacy and security
- Telemetry off by default; no analytics beacons or silent cloud calls.
- Secrets must never be committed, logged, placed in URLs, or returned in API responses.
- API endpoints require authentication, authorization, validation, rate limiting and bounded execution.
- Remote URLs require scheme/host validation, redirect controls and SSRF protection.
- Circuit execution must be isolated from arbitrary user code.
- Marketplace circuits require signatures, provenance, static validation and sandboxed execution.
- Quantum-safe key migration must distinguish KEM (ML-KEM) from signatures (ML-DSA); it must not claim to convert RSA/ECC keys into equivalent PQC keys.

## Implementation status

| Capability | Status | Acceptance gate |
|---|---|---|
| Typed QTE plans for Bell and QRNG | Implemented | Planner tests |
| Qiskit circuit construction | Implemented | Aer execution tests |
| Local Aer backend | Implemented | Deterministic invariant tests |
| Golden result verification | Implemented for current circuits | Negative and positive tests |
| SHA3 + ML-DSA-65 binding | Implemented in isolated subsystem | Key, sign, verify, tamper tests |
| Local IPFS adapter | Implemented, optional | CID validation and integration test against local node |
| Authenticated FastAPI interface | Implemented | Auth, schema and bounds tests |
| Celery/Redis configuration | Initial configuration only | Durable task lifecycle and integration tests |
| Durable job database | Planned | Crash recovery and concurrency tests |
| IBM Quantum adapter | Planned | Live canary with explicit user credentials |
| AWS Braket adapter | Planned | Live canary, cost cap and cancellation tests |
| Google/Cirq adapter | Planned | Live canary and provider contract tests |
| Shor, Grover, VQE, QAOA, QML, QKD, QPE, HHL | Planned | Algorithm-specific mathematical and known-answer tests |
| Circuit optimization and noise mitigation | Planned | Benchmark suite and topology-aware tests |
| IDE extensions and dashboard | Planned | UX, accessibility and security tests |
| Signed algorithm marketplace | Planned | Signature, review, sandbox and provenance tests |
| On-prem/private ledger and domain solvers | Planned | Enterprise threat model and operational validation |

## Delivery phases

### Phase 1 — local foundation
Complete local Aer, typed plans, ML-DSA binding, API authentication, CLI, local persistence, golden circuits and package smoke tests.

### Phase 2 — provider connectivity
Add IBM, AWS and Google adapters individually. Each provider requires a contract fixture, optional live canary, explicit credential setup, cost ceiling, queue timeout, cancellation and status mapping.

### Phase 3 — algorithm depth and intelligence
Implement mathematical algorithms one at a time, add QTE explanation and verifier loops, circuit topology optimization, noise models and carefully measured error mitigation.

### Phase 4 — ecosystem and enterprise
Add IDE extensions, a signed marketplace, QML bridges, domain solvers, private deployment, key migration utilities and private-ledger options.

## Commercial and operational requirements
The supplied transcript proposes Core (free/local), Pro ($19/month) and Enterprise (custom/on-prem) tiers. These are product proposals only; no billing, entitlement or pricing claim is active until commercial, legal, support, provider-cost and compliance requirements are implemented. Add cost caps before exposing any paid hardware execution.

Required launch documents include an acceptable-use policy, threat model, API reference, quickstart, algorithm limitations, privacy/data-flow statement, release policy, incident response, provider credential guide and security disclosure process.
