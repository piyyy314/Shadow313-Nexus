# Quantum Platform Threat Model

**Status:** Engineering threat model for the local-first subsystem; not a certification or independent penetration-test report.

## Scope and trust boundaries

The subsystem is implemented under `shadow313/quantum_platform/`. Its primary boundaries are:

1. CLI/API request boundary: untrusted goals, backend names, shots, API keys and binding records enter here.
2. Planner/circuit boundary: natural-language intent is translated into typed, allowlisted plans; model-generated code is never executed.
3. Execution boundary: Qiskit Aer is a local simulator. Remote hardware adapters are not enabled and no silent fallback is allowed.
4. Worker/queue boundary: API -> Celery -> Redis broker -> worker -> SQLite JobStore. Broker and result backend must use distinct URLs; production deployments should use separate Redis failure domains.
5. Persistence boundary: SQLite JobStore is local durable operational state, while SessionStore belongs to the wider NEXUS session subsystem. They are not interchangeable and do not inherit one another's encryption, authorization, retention or file-permission guarantees.
6. Key custody boundary: provider credentials use environment/OS keychain access; ML-DSA private signing material is AES-GCM encrypted under an OS-keychain wrapping key. These mechanisms have different threat models and require separate access controls.
7. Provenance boundary: ML-DSA signatures establish integrity/authenticity only when the public key is independently trusted. A self-presented public key alone does not establish identity.
8. External anchoring boundary: IPFS is disabled unless the caller explicitly opts in. Local IPFS is loopback-only; public pinning requires a separate privacy decision.

## Threats and controls

| Threat | Control | Residual risk / acceptance gate |
|---|---|---|
| Secret unavailable or keychain permission failure is hidden | Translate only keyring backend errors; preserve permission/programming exceptions | Runtime OS/keychain configuration still requires host validation |
| Signing-key file tampering or substitution | AES-GCM authenticated decryption, algorithm metadata check, owner-only file/directory modes, public/private key-pair challenge | Host compromise or compromised OS keychain remains out of scope |
| Worker hangs indefinitely | Celery soft/hard task time limits; bounded worker concurrency | A hard-killed worker may require queue redelivery and stale-job reconciliation |
| Broker and result backend share one failure point | Separate configuration variables and distinct URLs | Operators must deploy separate Redis instances/failure domains for actual HA |
| Multi-worker API rate-limit bypass | Redis-backed atomic sliding-window limiter; production mode fails closed without a shared limiter | Redis availability and network ACLs must be monitored |
| Stale or compromised API key | Expiry, overlapping active keys and live provider callback for revocation/rotation | Issuer-specific rotation and consumer reload must be implemented for each external provider |
| Simulator is represented as hardware | Typed simulator/hardware metadata consistency checks | New hardware adapters require explicit adapter-level tests and review |
| IPFS uploads without informed consent | Explicit `anchor_to_ipfs=True` opt-in; queued anchoring rejected until consent is persisted in job contract | User interface must explain data exposure before enabling remote pinning |
| QRNG shape-only validation | Monobit bias and pairwise correlation sanity checks | Statistical tests are not entropy certification and cannot establish cryptographic randomness |
| Forged or modified provenance record | Canonical SHA3-256 commitment and ML-DSA-65 signature verification | Trust anchor distribution, key rotation and revocation remain deployment responsibilities |
| Queue job IDs expose another user's data | API authentication and local job store | Per-tenant ownership/authorization is required before multi-tenant deployment |

## Secrets and rotation model

GitHub Actions uses GitHub OIDC to obtain short-lived Vault tokens. Vault issues leased database credentials and the scheduled workflow invokes an explicitly configured Vault database rotation endpoint. OIDC does not rotate arbitrary static API keys. Provider-specific adapters must create a replacement, stage it in Vault, verify consumers, overlap old/new credentials, and revoke the old credential. Never label a schedule-printing job as completed rotation.

Runtime workloads must authenticate with their own workload identity. GitHub Actions OIDC must not be reused as a production application's runtime identity.

## Persistence controls

- JobStore: SQLite database file mode 0600 on POSIX and private parent directory; state transitions are explicit and transactional.
- SessionStore: governed by its own implementation and controls. Do not assume its plaintext or encrypted storage paths have the same security properties as JobStore.
- Signing key: AES-GCM encrypted secret key, OS keychain wrapping key, strict file permissions and pair-integrity challenge on load.
- Retention, backup encryption, deletion, tenant isolation and disaster recovery require explicit deployment policies.

## Release gates

- Unit tests for exception typing, timeout configuration, queue isolation, API-key expiry/revocation, distributed rate limiting, QRNG sanity checks, IPFS consent and key-file tampering.
- Python 3.11 and 3.12 subsystem tests, Ruff and Black.
- Repository-wide CI, dependency, SAST, secret scanning, container and deployment validation.
- No merge while required checks are failed, pending, skipped unexpectedly, or externally blocked.
- Hardware execution, certified QRNG, multi-tenant queue access, and external provider key rotation remain disabled until their separate acceptance tests pass.
