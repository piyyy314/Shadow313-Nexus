# ShiatoAli baseline-trained anomaly detection

## Model

ShiatoAli uses scikit-learn's `IsolationForest` as an unsupervised anomaly detector. It learns the distribution of a reviewed historical event baseline and ranks case-linked events that differ from that baseline.

This is a fitted machine-learning model, not a hand-authored severity score, a language model, a malware classifier, or a calibrated probability estimator.

## Install

Install the optional machine-learning dependencies:

```bash
pip install -e '.[ml]'
```

The repository's `ml` optional extra includes scikit-learn, joblib, and ONNX Runtime. The current implementation requires scikit-learn; it does not yet export or load ONNX models.

## API

```http
POST /api/shiatoali/cases/{case_id}/ml-anomalies
Content-Type: application/json
X-API-Key: <configured-api-key>

{
  "baseline_event_ids": ["reviewed-event-001", "reviewed-event-002"]
}
```

The request requires 30–5,000 unique event IDs. The caller must select events that an analyst has reviewed as a suitable baseline. The service verifies that all IDs exist, trains the model from those events, then scores only events linked to the requested case.

## Feature engineering

The fixed feature vector uses:
- Event severity category.
- Log-scaled message length and token count.
- Token uniqueness ratio and Shannon character entropy.
- Hour-of-day and day-of-week cyclical features.
- Deterministic hashed buckets for source and event type.
- Presence of selected security-relevant command markers.

Host, username, and source IP identity values are deliberately excluded from model features to reduce identity memorization and tenant leakage.

The stored event message is already passed through ShiatoAli's redaction layer. Feature extraction truncates message text to 20,000 characters and emits only numeric features.

## Score semantics

The API returns:
- `is_anomaly`: IsolationForest's `predict` result (`-1` means outlier).
- `raw_decision_score`: the model's raw decision-function value.
- `anomaly_tail_rank`: empirical percentage of baseline scores that are at least as anomalous as the scored event.

`anomaly_tail_rank` is a baseline-relative ranking aid. It is **not** a probability, calibrated confidence, severity score, or estimate of maliciousness. An anomaly is not proof of compromise.

## Operational safeguards and limitations

1. Baselines are explicit analyst selections. The system must not label all events without alerts as benign.
2. Baseline event IDs must be unique and cannot overlap the case events being scored.
3. Training requires at least 30 events and caps the baseline and scoring batch at 5,000 events.
4. The model is fitted for each API request and exists only in that request's process memory. Model registry, persistence, drift monitoring, approval, and rollback are future work.
5. A baseline contaminated by attacker activity can reduce detection quality.
6. IsolationForest can produce false positives and false negatives; analyst review remains mandatory.
7. The current ShiatoAli schema is not tenant-scoped. This endpoint inherits the existing API-key gate but does not claim multi-tenant isolation.

## Verification

Tests cover deterministic feature generation, identity-field exclusion, minimum baseline size, duplicate IDs, timestamp validation, fit/score behavior, API authentication, and baseline/case overlap rejection.