"""Regression tests for explicit NEXUS ML engine failure behavior."""

import pytest

from nexus_toolkit.core.ml_engine import NexusMLEngine


class FailingFitEstimator:
    def fit(self, _matrix):
        raise OSError("fit backend unavailable")


class FailingPredictEstimator:
    def fit(self, _matrix):
        return None

    def predict(self, _matrix):
        raise TimeoutError("prediction backend timed out")


def _disable_sklearn(engine):
    engine._sklearn_import_error = "ImportError"
    return None


def test_empty_training_data_is_rejected(monkeypatch):
    monkeypatch.setattr(NexusMLEngine, "_try_import_sklearn", _disable_sklearn)
    engine = NexusMLEngine()

    with pytest.raises(ValueError, match="at least one row"):
        engine.fit([])

    assert engine.stats()["fitted"] is False


def test_ragged_and_non_finite_training_data_are_rejected(monkeypatch):
    monkeypatch.setattr(NexusMLEngine, "_try_import_sklearn", _disable_sklearn)
    engine = NexusMLEngine()

    with pytest.raises(ValueError, match="expected 2"):
        engine.fit([[1.0, 2.0], [3.0]])

    with pytest.raises(ValueError, match="non-finite"):
        engine.fit([[1.0, 2.0], [3.0, float("nan")]])


def test_predict_before_fit_returns_an_explicit_error_result(monkeypatch):
    monkeypatch.setattr(NexusMLEngine, "_try_import_sklearn", _disable_sklearn)
    engine = NexusMLEngine()

    result = engine.predict([1.0, 2.0])

    assert result.model_used == "unfitted"
    assert result.status == "error"
    assert result.error == "model_not_fitted"
    assert result.confidence == 0.0


def test_z_score_fallback_is_explicit_when_sklearn_is_unavailable(monkeypatch):
    monkeypatch.setattr(NexusMLEngine, "_try_import_sklearn", _disable_sklearn)
    engine = NexusMLEngine()
    engine.fit([[0.0, 0.0], [0.0, 1.0], [1.0, 0.0]])

    result = engine.predict([10.0, 10.0], log_id="evt-1")

    assert result.is_anomaly is True
    assert result.model_used == "z-score (scikit-learn unavailable)"
    assert engine.stats()["backend"] == "z_score_fallback"


def test_fit_backend_failure_preserves_cause_and_does_not_mark_fitted(monkeypatch):
    monkeypatch.setattr(
        NexusMLEngine, "_try_import_sklearn", lambda self: FailingFitEstimator()
    )
    engine = NexusMLEngine()

    with pytest.raises(RuntimeError, match="IsolationForest fitting failed") as error:
        engine.fit([[0.0, 0.0], [1.0, 1.0]])

    assert isinstance(error.value.__cause__, OSError)
    assert engine.stats()["fitted"] is False


def test_predict_backend_failure_preserves_cause(monkeypatch):
    monkeypatch.setattr(
        NexusMLEngine, "_try_import_sklearn", lambda self: FailingPredictEstimator()
    )
    engine = NexusMLEngine()
    engine.fit([[0.0, 0.0], [1.0, 1.0]])

    with pytest.raises(RuntimeError, match="IsolationForest prediction failed") as error:
        engine.predict([0.5, 0.5])

    assert isinstance(error.value.__cause__, TimeoutError)


def test_prediction_rejects_feature_dimension_mismatch(monkeypatch):
    monkeypatch.setattr(NexusMLEngine, "_try_import_sklearn", _disable_sklearn)
    engine = NexusMLEngine()
    engine.fit([[0.0, 0.0], [1.0, 1.0]])

    with pytest.raises(ValueError, match="expected 2"):
        engine.predict([0.5])


def test_batch_rejects_mismatched_log_ids(monkeypatch):
    monkeypatch.setattr(NexusMLEngine, "_try_import_sklearn", _disable_sklearn)
    engine = NexusMLEngine()
    engine.fit([[0.0, 0.0], [1.0, 1.0]])

    with pytest.raises(ValueError, match="log_ids has 1 entries"):
        engine.predict_batch([[0.5, 0.5], [0.6, 0.6]], log_ids=["one"])
