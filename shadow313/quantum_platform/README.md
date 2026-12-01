# Shadow313 Quantum Platform subsystem

This package is an isolated, local-first quantum-computing subsystem inside NEXUS. It does not replace the existing security engineering toolkit.

## Implemented in this first tranche

- Deterministic QTE intent planning for Bell-state preparation and simulator-based random-bit circuits.
- Typed Qiskit circuit construction; no dynamic Python execution.
- Explicit Qiskit Aer local simulator backend and bounded shot counts.
- Golden invariant checks for Bell-state correlations and QRNG result shape.
- SHA3-256 payload commitments with real ML-DSA-65 (FIPS 204) public-key signatures, with a 32-byte OS-keychain wrapping key and an encrypted mode-0600 local private-key file.
- Optional local IPFS anchoring that returns only a confirmed CID; unavailable IPFS is an explicit error.
- No telemetry, no automatic cloud routing, and no cloud credentials required for local operation.

## Important capability boundaries

- The ...313 timestamp is a provenance convention, not a source of cryptographic entropy or proof of physical execution.
- Aer is a simulator. Simulated bitstrings are not certified quantum randomness.
- Shor, Grover, VQE, QAOA, BB84, QPE, HHL, QML and the remaining catalog entries are registered as planned, not implemented.
- IBM Quantum, AWS Braket, Google Quantum and custom hardware adapters are not enabled in this tranche. They must be explicitly configured, tested, and budget-limited before use.
- ML-DSA-65 is the standardized FIPS 204 algorithm derived from the Dilithium family; this code does not claim FIPS 140 module validation.
- IPFS is optional and local by default. Public pinning or external gateways require a separate, explicit privacy decision.

Install local quantum dependencies with:

```bash
pip install -e ".[quantum]"  # includes Qiskit, Aer, pqcrypto and keyring
```

The CLI entry points are `shadow313-quantum` and the root `shadow313` commands. Supported commands include `status`, `plan`, `run`, `agent`, `chat`, `bind`, `verify`, `history` and `config`. For example, use `shadow313 qte plan "generate 256 quantum random bits"` to inspect an approved plan before execution.


## Optional asynchronous execution

Install `pip install -e ".[quantum-queue,quantum,dashboard]"`, configure distinct `SHADOW313_REDIS_BROKER_URL` and `SHADOW313_REDIS_RESULT_BACKEND_URL` values, construct a `JobStore`, and provide an enqueue callback to `create_app`. A worker can be created with `create_worker_app()`. The SQLite job store enforces queued/running/completed/failed/cancelled transitions. Use separate Redis failure domains in production; separate logical databases on one instance are not high availability. Set `SHADOW313_RATE_LIMIT_REDIS_URL` for the shared API limiter and `SHADOW313_ENV=production` so the API fails closed when distributed limiting is not configured. Worker timeouts default to a 240-second soft and 300-second hard limit; override with `SHADOW313_QUANTUM_SOFT_TIME_LIMIT` and `SHADOW313_QUANTUM_HARD_TIME_LIMIT`. IPFS anchoring is disabled unless the caller explicitly passes `anchor_to_ipfs=True`. API keys support overlap, expiry and live revocation through `api_keys` or an `api_key_provider` that reloads the active key set. QRNG checks include monobit bias and pairwise correlation sanity tests; these are not entropy certification.
