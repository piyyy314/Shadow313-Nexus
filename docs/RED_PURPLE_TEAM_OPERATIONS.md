# Shadow313 NEXUS Red/Purple-Team Operations

## Operating model

Red-team execution and purple-team detection validation are separate control
planes. A red-team run is not a successful assessment merely because a test
runner returned zero; a purple-team pass requires corroborating telemetry and
an alert mapped to the expected ATT&CK technique.

## Authorization gate

Every engagement must carry:
- a unique engagement/change identifier;
- the approving owner;
- an explicit allowlist of exact targets;
- a timezone-aware expiration;
- a traceable authorization reference.

The coordinator rejects missing, expired, malformed, or out-of-scope
authorization before calling an executor. It also requires a configured
trusted authorization-verifier adapter that checks the approval against an
authoritative source (for example, a signed engagement record or approved
change-management system). A caller-created authorization object is not proof
of approval. Missing or failed verification blocks execution. Wildcards and
implicit network ranges are not accepted by the coordinator.

## Red-team execution adapter

AtomicChain deliberately contains no arbitrary command runner or embedded
attack payloads. A production adapter must be reviewed and deployed separately.
It must:
- enforce the same target allowlist at execution time;
- use a dedicated, disposable, instrumented lab or explicitly approved asset;
- apply test-specific prerequisites, timeouts, and cleanup;
- return `status=completed` only after the test actually ran;
- return durable evidence identifiers and an executor/run reference;
- report partial execution, cleanup failure, or runner outage as failure.

A missing adapter is `not_configured`; a runner exception is `failed`.

## Purple-team telemetry adapter

The telemetry adapter receives the evidence identifiers from the completed
red-team run and the exact target. It must query the configured SIEM/EDR or
event store, correlate the observed events to ATT&CK techniques, and return
alert identifiers plus measured detection latency where available.

Coverage is counted only when the expected technique is present in the
observed detection results and at least one valid alert identifier is returned.
A test that executed but produced no matching alert is a detection gap
(`not_detected`), not a pass. Missing telemetry connectivity is
`not_configured`, not zero-gap coverage.

The repository includes `ShiatoAliDetectionQuery`, which queries persisted
ShiatoAli alerts by the executor's exact event IDs and exact target host:

```python
from shadow313.tools.purpleteam.shiatoali_adapter import ShiatoAliDetectionQuery
from shadow313.v4.shiatoali.service import ShiatoAliStore

store = ShiatoAliStore()  # Configure SHIAATOALI_DATABASE_URL for shared PostgreSQL.
detection_query = ShiatoAliDetectionQuery(store)
```

The approved executor must ingest real telemetry into ShiatoAli and return the
resulting event IDs as evidence IDs (maximum 100 per atomic execution). The adapter first verifies that every
event ID exists for the exact target host, then queries alerts linked to those
events. Missing or out-of-scope event IDs fail validation; they are not counted
as detection gaps. A valid ingested event with no matching alert is reported as
`not_detected`. The adapter returns alert IDs and the original
`EventInput.source` labels. These are ingestion metadata, not independent
source attestation; production source identity requires source-specific
credentials, mTLS, or signed source events. The signed detection record
preserves the telemetry adapter and source labels.
It does not generate telemetry, simulate alerts, or infer detection from a
successful executor response. The caller still must inject a trusted
authorization verifier, ML-DSA receipt issuer/verifier, durable evidence
ledger, and an approved executor adapter.

## Required engagement evidence

Each engagement should preserve:
1. authorization reference and exact target scope;
2. test catalog version and test identifier;
3. executor identity, version, timestamps, and run reference;
4. raw event/evidence identifiers and collection source;
5. alert identifiers, mapped technique, and detection latency;
6. cleanup result and any residual-risk notes;
7. signed 313-BIND receipt once the production signer and trust pin are
   provisioned and independently verified.

## Durable evidence ledger and 313-BIND linkage

`shadow313.tools.purpleteam.evidence_ledger.EvidenceLedger` provides a
SQLite-backed append-only record store. It uses serialized transactions,
unique engagement/execution/evidence keys, owner-only POSIX file permissions,
database triggers that reject ordinary UPDATE/DELETE operations, and a
SHA3-512 hash chain across records.

Every record must carry a 313-BIND receipt whose signed payload commits to the
exact engagement ID, execution ID, evidence ID, evidence type, and SHA3-256
digest of the evidence object. Execution evidence objects also bind the
authorization reference, exact target, test ID, ATT&CK technique, executor run
reference, and original executor evidence. Detection records bind the target,
authorization reference, test, executor reference, observed techniques, alert
IDs, latency, and source evidence IDs. The ledger rejects receipts that do not
commit to that exact evidence. Use `pinned_313_bind_verifier(trusted_public_key)` to
construct the verifier backed by `TemporalBinder.verify` and the deployment's
pinned ML-DSA-65 public key. Do not use a permissive test callback in production.

The SQLite triggers are defense in depth, not hardware-backed WORM storage.
A local database administrator can replace the database or its schema. The
hash chain detects ordinary row tampering and sequence gaps; it does not by
itself prove that an attacker with database-level control did not roll back or
replace the entire file. Production deployments must periodically export and
sign ledger checkpoints or anchor them in an independently administered
append-only store. AtomicChain now accepts an injected evidence ledger, 313-BIND receipt
issuer, and pinned receipt verifier. It requires the executor to return the
full evidence objects corresponding one-to-one with its evidence IDs. For
each object, AtomicChain computes the SHA3-256 evidence digest, requests a
receipt over the exact engagement/execution/evidence commitment, and appends
the record through the ledger. It does not return execution status
`completed` unless every evidence append reports `committed`. A ledger or
signing failure returns `incomplete`; partial commits remain visible and are
not represented as a successful execution.

After telemetry correlation, AtomicChain also commits a signed
`purple_team_detection_result` record containing the expected technique,
observed technique list, alert IDs, latency, target, and source evidence IDs.
A detection result is not returned as a final `detected` or `not_detected`
outcome if that evidence commit fails.

This lifecycle integration is adapter-driven and covered by unit tests, but
it is not a live deployment: the production BIND receipt issuer, pinned
public-key verifier, authoritative authorization service, executor, and
SIEM/EDR query adapter must still be provisioned and validated together in an
authorized lab. Execution tickets are now stored in the SQLite ledger and
bind the engagement, exact target, test, ATT&CK technique, authorization
reference, executor identity, evidence IDs, and authorization expiry. They are
consumed transactionally with context matching and single-use semantics
across workers sharing that database. This does not make
the local SQLite file tamper-proof: database administrators can still replace
or roll back the file. External checkpoints and authoritative engagement
state transitions remain required for production-grade custody and governance.

## Current implementation boundary

The AtomicChain module now enforces signed durable evidence commits for
executor evidence and detection outcomes when the required adapters are
injected. It also issues and consumes single-use execution tickets through
the SQLite evidence ledger. The project does not yet implement
a live Atomic Red Team runner, authoritative approval service, SIEM/EDR
connector, external ledger checkpoint anchor, or production engagement
scheduler. Those integrations must be added and tested against a dedicated
authorized lab before marketing or operational claims describe live
red/purple-team capability.

The older `shadow313/v4/simulation/red_team_sim.py` is a synthetic model.
Its outputs are simulation results, not measured platform detection rates and
not proof of live security effectiveness.
