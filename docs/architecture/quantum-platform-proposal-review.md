# Quantum-platform proposal: implementation review

Status: proposal review, not an implemented product specification  
Source: Duck.ai transcript supplied on 2026-12-01  
Last reviewed: 2026-12-01

## Repository boundary

The current Shadow313 NEXUS repository is a security engineering toolkit with a Python package, CLI, API surfaces, SentinelOS, Ghost Watch, and ShiatoAli SOC components. The backend/quantum_engine, backend/orchestrator, and backend/binding directories described in the transcript are proposed additions; they are not present as an implemented quantum platform in the audited repository.

Do not replace or remove the existing security toolkit to make room for the proposal. A quantum-computing product should be implemented as a separately scoped subsystem or repository with explicit ownership and release boundaries.

## Why the supplied code examples are not production-ready

The transcript is useful as a product vision, but several code snippets are explicitly simulations or contain correctness/security defects:

1. The proposed DilithiumSeal uses HMAC-SHA3-512 with a private secret. HMAC is not ML-DSA/Dilithium, and the example's verify method recomputes the HMAC using the private key rather than verifying with a public key. It must not be described as a post-quantum digital signature.
2. The proposed ShorOrchestrator parser maps the word "factor" to a two-qubit CNOT circuit. That is not Shor's factoring algorithm and cannot substantiate a factoring result.
3. The proposed QRNG test ends with assertTrue(True), so it does not test entropy, randomness, bias, or statistical quality.
4. The proposed telemetry endpoint returns fixed values such as total bind counts, fidelity, and queue depth. Those values are not measurements from a database or quantum backend.
5. The IPFS example returns the string LOCAL_ONLY_CID when IPFS is unavailable. That string is not a content identifier and must not be reported as an anchored record.
6. The proposed Celery worker contains a hard-coded production-looking signing key and a localhost Redis broker. It does not provide production secret management, durable job-state reconciliation, or a configured external hardware integration.
7. The example API routes do not establish production authentication, authorization, rate limits, resource budgets, request-size limits, or durable ownership checks.
8. The proposed circuit parser uses string matching to generate a generic circuit. It does not validate quantum semantics, backend topology, transpilation quality, or result correctness.

These are reasons not to copy the snippets into the production package unchanged. They do not invalidate the product vision.

## Acceptance criteria for a real quantum subsystem

Before any quantum capability is advertised as implemented:

- Use supported Qiskit APIs and a real local simulator backend for reproducible tests.
- Implement each algorithm as a separately tested circuit module with known-answer fixtures and resource limits.
- For factoring, use mathematically correct period finding and Shor circuit construction; do not infer factors from a template label.
- Verify circuits with statevector/unitary checks on small instances and compare measured outputs with known classical answers where appropriate.
- Treat hardware execution as asynchronous jobs with durable job IDs, explicit queued/running/completed/failed/cancelled states, timeout budgets, and cancellation.
- Keep IBM/AWS/Google credentials in an approved secret store; never embed provider keys in source or workflow defaults.
- Use a maintained ML-DSA implementation for digital signatures, with key generation, public-key verification, serialization, rotation, and tamper tests. HMAC may be used for message authentication but must never be labelled Dilithium or a public-key signature.
- Make timestamp semantics explicit. A timestamp suffix is a provenance convention, not a cryptographic security property.
- Only claim IPFS anchoring when a real node or approved pinning service confirms a valid CID and the record can be retrieved and verified.
- Protect every API route with authentication, authorization, validation, rate limiting, audit logging, and bounded execution.
- Distinguish simulator results, hardware results, cached results, and demonstrations in every API response and dashboard.
- Do not claim quantum advantage, certified randomness, FIPS validation, or hardware support without reproducible benchmark and validation evidence.

## Integration rule

If the quantum roadmap is approved, create a separate architecture proposal and implementation plan with its own dependency group, tests, threat model, API contract, and CI jobs. Do not merge demonstration values, simulated signatures, or stub algorithms into the current security-toolkit release path.
