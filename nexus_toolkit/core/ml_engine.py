"""
nexus_toolkit.core.ml_engine
──────────────────────────────
ML anomaly detection engine for the NEXUS toolkit.

Uses IsolationForest with z-score scoring over feature vectors from
log_parser.py. A pure-Python z-score backend is used only when scikit-learn
is not installed; model execution failures are surfaced to callers.

Provides:
  - NexusMLEngine: train/predict on feature vectors
  - AnomalyScore: structured prediction result
  - ModelRegistry: save/load trained models
"""
from __future__ import annotations

import math
import statistics
from dataclasses import dataclass
from typing import Optional


@dataclass
class AnomalyScore:
    """Anomaly detection result for a single log entry."""

    log_id: str
    score: float  # 0.0 = normal, 1.0 = highly anomalous
    is_anomaly: bool
    confidence: float
    top_features: list[str]
    model_used: str
    status: str = "ok"
    error: Optional[str] = None


class NexusMLEngine:
    """ML anomaly detection engine with an explicit z-score fallback."""

    def __init__(self, threshold: float = 0.6) -> None:
        if not math.isfinite(threshold) or not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be a finite value between 0.0 and 1.0")

        self.threshold = threshold
        self._fitted = False
        self._means: list[float] = []
        self._stds: list[float] = []
        self._sklearn_import_error: str | None = None
        self._sklearn = self._try_import_sklearn()

    def _try_import_sklearn(self):
        """Return an IsolationForest, or None only when sklearn is unavailable."""
        try:
            from sklearn.ensemble import IsolationForest

            return IsolationForest(contamination=0.1, random_state=313)
        except ImportError as exc:
            self._sklearn_import_error = type(exc).__name__
            return None
        except Exception as exc:
            raise RuntimeError(
                "Unexpected error while initializing the scikit-learn backend"
            ) from exc

    @staticmethod
    def _validated_matrix(feature_matrix: list[list[float]]) -> list[list[float]]:
        if not feature_matrix:
            raise ValueError("feature_matrix must contain at least one row")

        width = len(feature_matrix[0])
        if width == 0:
            raise ValueError("feature vectors must contain at least one feature")

        matrix: list[list[float]] = []
        for row_index, row in enumerate(feature_matrix):
            if len(row) != width:
                raise ValueError(
                    f"feature vector at row {row_index} has {len(row)} values; "
                    f"expected {width}"
                )
            try:
                values = [float(value) for value in row]
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError(
                    f"feature vector at row {row_index} contains a non-numeric value"
                ) from exc
            if not all(math.isfinite(value) for value in values):
                raise ValueError(
                    f"feature vector at row {row_index} contains a non-finite value"
                )
            matrix.append(values)
        return matrix

    def fit(self, feature_matrix: list[list[float]]) -> None:
        """Train on normal traffic or raise an explicit input/backend error."""
        matrix = self._validated_matrix(feature_matrix)
        n_features = len(matrix[0])

        means: list[float] = []
        stds: list[float] = []
        for index in range(n_features):
            column = [row[index] for row in matrix]
            means.append(statistics.mean(column))
            std = statistics.stdev(column) if len(column) > 1 else 0.0
            stds.append(max(std, 1e-9))

        if self._sklearn is not None:
            try:
                self._sklearn.fit(matrix)
            except Exception as exc:
                raise RuntimeError(
                    "IsolationForest fitting failed; model was not marked fitted"
                ) from exc

        self._means = means
        self._stds = stds
        self._fitted = True

    def predict(
        self,
        feature_vector: list[float],
        log_id: str = "",
        feature_names: Optional[list[str]] = None,
    ) -> AnomalyScore:
        """Predict an anomaly score or raise an explicit input/backend error."""
        if not self._fitted:
            return AnomalyScore(
                log_id=log_id,
                score=0.0,
                is_anomaly=False,
                confidence=0.0,
                top_features=[],
                model_used="unfitted",
                status="error",
                error="model_not_fitted",
            )

        if len(feature_vector) != len(self._means):
            raise ValueError(
                f"feature_vector has {len(feature_vector)} values; "
                f"expected {len(self._means)}"
            )
        try:
            values = [float(value) for value in feature_vector]
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("feature_vector contains a non-numeric value") from exc
        if not all(math.isfinite(value) for value in values):
            raise ValueError("feature_vector contains a non-finite value")

        z_scores = [
            abs(value - mean) / std
            for value, mean, std in zip(values, self._means, self._stds, strict=True)
        ]
        max_z = max(z_scores) if z_scores else 0.0
        mean_z = statistics.mean(z_scores) if z_scores else 0.0
        score = min(1.0, (max_z * 0.6 + mean_z * 0.4) / 5.0)
        is_anomaly = score >= self.threshold

        top_indices = sorted(
            range(len(z_scores)), key=lambda index: -z_scores[index]
        )[:3]
        if feature_names:
            top_features = [
                feature_names[index]
                for index in top_indices
                if index < len(feature_names)
            ]
        else:
            top_features = [f"dim_{index}" for index in top_indices]

        model_used = (
            "z-score (scikit-learn unavailable)"
            if self._sklearn is None and self._sklearn_import_error
            else "z-score"
        )
        if self._sklearn is not None:
            try:
                prediction = self._sklearn.predict([values])[0]
            except Exception as exc:
                raise RuntimeError("IsolationForest prediction failed") from exc
            if prediction == -1:
                score = max(score, 0.7)
                is_anomaly = True
            model_used = "IsolationForest+z-score"

        return AnomalyScore(
            log_id=log_id,
            score=round(score, 3),
            is_anomaly=is_anomaly,
            confidence=round(min(1.0, score * 1.5), 3),
            top_features=top_features,
            model_used=model_used,
        )

    def predict_batch(
        self,
        feature_matrix: list[list[float]],
        log_ids: Optional[list[str]] = None,
        feature_names: Optional[list[str]] = None,
    ) -> list[AnomalyScore]:
        """Predict a batch, rejecting mismatched identifiers explicitly."""
        if log_ids is not None and len(log_ids) != len(feature_matrix):
            raise ValueError(
                f"log_ids has {len(log_ids)} entries; "
                f"expected {len(feature_matrix)}"
            )
        ids = log_ids if log_ids is not None else [
            f"log-{index}" for index in range(len(feature_matrix))
        ]
        return [
            self.predict(vector, log_id=ids[index], feature_names=feature_names)
            for index, vector in enumerate(feature_matrix)
        ]

    def stats(self) -> dict:
        """Return model state and the active backend without hiding failures."""
        return {
            "fitted": self._fitted,
            "n_features": len(self._means),
            "threshold": self.threshold,
            "sklearn": self._sklearn is not None,
            "backend": (
                "isolation_forest"
                if self._sklearn is not None
                else "z_score_fallback"
            ),
            "sklearn_import_error": self._sklearn_import_error,
        }
