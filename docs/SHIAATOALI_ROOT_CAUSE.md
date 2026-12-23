# ShiatoAli Root-Cause Intelligence

## Purpose

ShiatoAli Root-Cause Intelligence ranks candidate initiating observations for analyst investigation. It is an explainable triage aid, not an automated attribution engine.

The implementation is intentionally conservative:

- A single event never produces a leading root-cause candidate.
- The earliest observed event is not assumed to be the initial compromise.
- Shared entities and temporal ordering are represented as associations, not causal proof.
- Ranking points are heuristic and are not calibrated probabilities.
- No containment, remediation, or incident closure is triggered automatically.

## API

### GET /api/shiatoali/cases/{case_id}/root-cause

Requires the existing ShiatoAli API-key authentication.

The endpoint reads only the events that originate from alerts explicitly linked to the requested case. It returns:

- status: requires_analyst_review or insufficient_evidence
- leading_candidate: highest-ranked candidate when evidence sufficiency gates pass
- candidates: up to ten ranked events with score components and evidence references
- relationships: adjacent, time-ordered events sharing a host, username, or source IP
- timeline: chronological view of the case-linked observations
- alternative_hypotheses: competing explanations to consider
- limitations: explicit interpretation constraints

The current case model links alerts to cases; it does not yet support independently linking arbitrary events. Consequently, this endpoint does not analyze every event in the event store.

### Candidate ranking

The current deterministic ranking components are:

| Component | Points |
|---|---:|
| Earliest observed event in supplied case telemetry | +15 |
| Low severity | +2 |
| Medium severity | +6 |
| High severity | +10 |
| Critical severity | +14 |
| Each linked alert | +10, capped at +20 |
| ATT&CK technique metadata on linked alerts | +5, capped at +5 |

A candidate is eligible to become the leading candidate only when the case contains at least two observations and its ranking score is at least 25. The score is a ranking aid, not a probability, confidence percentage, or risk score.

### Relationship generation

Relationships are created between adjacent events sharing one of these normalized entity values:

- host
- username
- src_ip

Only relationships within the configured time window (default 24 hours) are emitted. Every relationship includes causal_claim: false. A shared host or account can be normal operational behavior and must be investigated in context.

## Analyst review audit

### POST /api/shiatoali/cases/{case_id}/root-cause/review

An authenticated API-key holder can record one of three review decisions:

- accept_candidate
- reject_candidate
- request_more_evidence

The candidate event must be linked to an alert already linked to the case. The server derives the actor identity from the authenticated API credential and writes the decision and rationale to the case activity log. A client cannot submit an arbitrary actor identity.

This is an audit trail, not role-based authorization: the current API uses API-key authentication and does not yet enforce analyst/admin roles. The review record also does not independently establish the truth of an attribution.

## Example request

    curl --fail-with-body \
      -H "X-API-Key: $SHADOW313_API_KEY" \
      "https://YOUR_API_HOST/api/shiatoali/cases/CASE_ID/root-cause"

Do not place API keys directly in source code, shell history, tickets, or screenshots.

## ML anomaly analysis

The separate POST /api/shiatoali/cases/{case_id}/ml-anomalies endpoint uses the optional scikit-learn extra and an analyst-selected baseline. See SHIAATOALI_ML_ANOMALY.md.

IsolationForest anomaly tail ranks are empirical comparisons against the selected baseline. They are not probabilities or proof of malicious behavior. The model is fitted per request and is not persisted.

## Security and operational boundaries

- Both endpoints inherit the existing API-key authentication.
- The current ShiatoAli case and event schema is not tenant-scoped. Do not expose it as a multi-tenant service until tenant identity is enforced in every storage query and API operation.
- Analysis is bounded to 1,000 case-linked events for RCA and 5,000 events for ML scoring/training.
- The ML baseline must contain 30–5,000 unique event IDs selected by an analyst.
- RCA and ML results are computed on request; assessment and model artifacts are not persisted.
- The current evidence references are event and alert IDs. This feature does not yet provide a cryptographic chain-of-custody ledger or independently trusted timestamps.
- Forensic PDF export, persistent model registry, analyst approval workflow, and automated response are separate follow-on capabilities.

## Verification

The associated tests cover empty and insufficient evidence, candidate ranking, relationship semantics, time-window boundaries, invalid timestamps, duplicate IDs, event limits, API authentication, case scoping, ML baseline validation, deterministic scoring, and incident/baseline overlap.

CI status is authoritative for whether a specific commit passed. A draft PR or successful individual check does not imply that the feature is merged or deployed.
