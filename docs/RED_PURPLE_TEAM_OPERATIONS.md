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

## Current implementation boundary

The AtomicChain module provides authorization-verifier, scope checks, adapter
contracts, truthful execution states, one-time in-process execution tickets,
evidence requirements, and detection validation. It does not itself implement
a live Atomic Red Team runner, authoritative approval service, SIEM/EDR
connector, durable engagement ledger, or production engagement scheduler.
Those integrations must be added and tested against a dedicated authorized lab
before marketing or operational claims describe live red/purple-team capability.

The older `shadow313/v4/simulation/red_team_sim.py` is a synthetic model.
Its outputs are simulation results, not measured platform detection rates and
not proof of live security effectiveness.
