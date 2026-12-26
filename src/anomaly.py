"""Machine-learning based behavioural anomaly detector.

Learns normal tool behaviour from collected features and assigns an anomaly
score to new activity. Treated as an additional signal, never the sole
reason to block.
"""

from __future__ import annotations

import bisect
import os
from statistics import mean, stdev
from typing import Any

import numpy as np

try:
    from sklearn.ensemble import IsolationForest

    _SKLEARN = True
except Exception:
    _SKLEARN = False

MODEL_FILE = os.path.join(
    os.path.dirname(__file__), "..", "models", "anomaly_model.joblib"
)

FEATURE_KEYS = [
    "call_frequency",
    "request_size",
    "response_size",
    "network_connections",
    "file_accesses",
    "process_spawns",
]


class AnomalyDetector:
    def __init__(self, model_file: str = MODEL_FILE) -> None:
        self.model_file = model_file
        self.model: Any = None
        self.trained = False
        self._means: list[float] = []
        self._stds: list[float] = []
        self._calibration: list[float] = []
        self._use_sklearn = _SKLEARN
        self._load()

    def _load(self) -> None:
        if os.path.exists(self.model_file) and self._use_sklearn:
            try:
                import joblib

                payload = joblib.load(self.model_file)
                if isinstance(payload, dict):
                    self.model = payload.get("model")
                    self._calibration = list(payload.get("calibration") or [])
                else:  # older model files stored the estimator on its own
                    self.model = payload
                self.trained = self.model is not None
            except Exception:
                self.model = None
                self.trained = False

    def save(self) -> None:
        if not self._use_sklearn:
            return
        os.makedirs(os.path.dirname(self.model_file), exist_ok=True)
        try:
            import joblib

            if self.model is not None:
                joblib.dump(
                    {"model": self.model, "calibration": self._calibration},
                    self.model_file,
                )
        except Exception:
            pass

    def features_from_dict(self, raw: dict) -> List[float]:
        return [float(raw.get(k, 0.0)) for k in FEATURE_KEYS]

    def train(self, normal_samples: List[dict]) -> None:
        if not normal_samples:
            return
        X = np.array([self.features_from_dict(s) for s in normal_samples], dtype=float)

        if self._use_sklearn:
            from sklearn.ensemble import IsolationForest

            params = dict(n_estimators=100, contamination=0.1, random_state=42)
            self.model = IsolationForest(**params)
            self.model.fit(X)
            self.trained = True
            # Calibrate on a held-out slice of the normal samples. Scoring the
            # training points with the model that was fitted on them makes them
            # look more normal than new traffic, which inflates the false
            # positive rate at any threshold.
            n = len(X)
            if n >= 20:
                # Cross-fitted calibration: every normal sample is scored by a
                # forest that did not see it, so the reference distribution
                # matches what new traffic looks like.
                rng = np.random.default_rng(42)
                order = rng.permutation(n)
                folds = np.array_split(order, 5)
                calibration = []
                for fold in folds:
                    rest = np.setdiff1d(order, fold)
                    cal_model = IsolationForest(**params).fit(X[rest])
                    calibration.extend(cal_model.decision_function(X[fold]).tolist())
            else:
                calibration = self.model.decision_function(X).tolist()
            self._calibration = sorted(float(v) for v in calibration)
            self.save()
        else:
            self._means = [float(X[:, i].mean()) for i in range(X.shape[1])]
            self._stds = [
                float(X[:, i].std()) if X[:, i].std() > 0 else 1.0
                for i in range(X.shape[1])
            ]
            self.trained = True
            self._calibration = sorted(self._raw_score(s) for s in normal_samples)

        if not self._calibration:
            # Without calibration the raw score is unbounded, so a fixed
            # threshold has no stable meaning. Fall back to the training
            # distribution itself.
            self._calibration = sorted(self._raw_score(s) for s in normal_samples)

    def _raw_score(self, sample: dict) -> float:
        """Raw model output. Higher means more normal, on an unbounded scale."""
        if self._use_sklearn and self.model is not None:
            X = np.array([self.features_from_dict(sample)], dtype=float)
            return float(self.model.decision_function(X)[0])

        vals = self.features_from_dict(sample)
        total_z = 0.0
        for i, v in enumerate(vals):
            z = abs(v - self._means[i]) / self._stds[i]
            total_z += z
        avg_z = total_z / len(vals) if vals else 0.0
        return -avg_z

    def score(self, sample: dict) -> float:
        """Anomaly score in 0-1, where 1 is the most unusual.

        The raw model output is turned into a percentile against the training
        distribution, so the number has a stable meaning across models and
        data sets: 0.95 means "more unusual than 95% of normal traffic".
        """
        if not self.trained:
            return 0.5
        if not self._calibration:
            # Trained without calibration data (older model files): fall back
            # to a squashed raw score so behaviour stays bounded.
            return float(1.0 / (1.0 + np.exp(self._raw_score(sample))))
        raw = self._raw_score(sample)
        below = bisect.bisect_left(self._calibration, raw)
        equal = bisect.bisect_right(self._calibration, raw) - below
        # Count ties as half, so a sample sitting exactly on a training value
        # lands in the middle of that block instead of at its edge.
        normalcy = (below + 0.5 * equal) / len(self._calibration)
        return 1.0 - normalcy

    def is_anomalous(self, sample: dict, threshold: float = 0.95) -> tuple[bool, float]:
        score = self.score(sample)
        return score >= threshold, score
