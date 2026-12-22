from __future__ import annotations

import pytest

from shadow313.v4.shiatoali.ml_anomaly import (
    MINIMUM_BASELINE_EVENTS,
    ShiatoAliAnomalyModel,
    event_features,
)


def make_event(index, *, severity="low", message="scheduled service check"):
    return {
        "event_id": f"baseline-{index}",
        "timestamp": f"2026-12-{(index % 20) + 1:02d}T{index % 24:02d}:00:00Z",
        "source": "windows",
        "event_type": "service_status",
        "severity": severity,
        "message": message,
        "host": f"endpoint-{index % 5}",
        "username": f"user-{index % 3}",
    }


def test_feature_vector_is_fixed_size_finite_and_ignores_identity_fields():
    first = make_event(1)
    second = {**first, "host": "different-host", "username": "different-user"}
    assert event_features(first) == event_features(second)
    assert len(event_features(first)) == len(event_features(second))
    assert all(value == value and abs(value) != float("inf") for value in event_features(first))


def test_model_requires_analyst_selected_baseline_of_minimum_size():
    model = ShiatoAliAnomalyModel()
    with pytest.raises(ValueError, match="analyst-selected events"):
        model.fit([make_event(index) for index in range(MINIMUM_BASELINE_EVENTS - 1)])


def test_model_trains_and_scores_incident_events_deterministically():
    baseline = [make_event(index) for index in range(60)]
    incident = [{
        "event_id": "incident-1",
        "timestamp": "2026-12-22T03:14:00Z",
        "source": "windows",
        "event_type": "process_creation",
        "severity": "critical",
        "message": "powershell.exe -EncodedCommand downloadstring invoke-expression",
    }]

    first = ShiatoAliAnomalyModel(random_state=313)
    metadata = first.fit(baseline)
    result = first.score(incident)

    second = ShiatoAliAnomalyModel(random_state=313)
    second.fit(baseline)
    repeated = second.score(incident)

    assert metadata["training_events"] == 60
    assert metadata["baseline_selection"] == "analyst_selected"
    assert result["status"] == "scored"
    assert result["scored_events"] == 1
    assert result["results"][0]["event_id"] == "incident-1"
    assert result["results"][0]["anomaly_tail_rank"] == repeated["results"][0]["anomaly_tail_rank"]
    assert result["results"][0]["score_semantics"].startswith("empirical baseline-tail rank")
    assert "probability" in result["results"][0]["score_semantics"]


def test_model_rejects_duplicate_baseline_ids():
    model = ShiatoAliAnomalyModel()
    baseline = [make_event(index) for index in range(30)]
    baseline[-1]["event_id"] = baseline[0]["event_id"]
    with pytest.raises(ValueError, match="unique"):
        model.fit(baseline)


def test_model_rejects_baseline_event_as_incident_input():
    model = ShiatoAliAnomalyModel()
    baseline = [make_event(index) for index in range(30)]
    model.fit(baseline)
    with pytest.raises(ValueError, match="cannot also be scored"):
        model.score([baseline[0]])


def test_model_rejects_bad_timestamps_and_requires_training():
    model = ShiatoAliAnomalyModel()
    with pytest.raises(RuntimeError, match="trained"):
        model.score([make_event(90)])
    with pytest.raises(ValueError, match="ISO-8601"):
        event_features({**make_event(1), "timestamp": "invalid"})


def test_model_parameter_bounds_are_enforced():
    with pytest.raises(ValueError, match="between 50 and 1000"):
        ShiatoAliAnomalyModel(n_estimators=10)
