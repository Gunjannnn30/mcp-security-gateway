"""Machine-learning based behavioural anomaly detector.

Learns normal tool behaviour from collected features and assigns an anomaly
score to new activity. Treated as an additional signal, never the sole
reason to block.
"""

from __future__ import annotations

import bisect
import os
from statistics import mean, stdev
from typing import Any, Optional

import numpy as np

try:
    from sklearn.ensemble import IsolationForest

    _SKLEARN = True
except Exception:
    _SKLEARN = False

from .paths import default_model_file

FEATURE_KEYS = [
    "call_frequency",
    "request_size",
    "response_size",
    "network_connections",
    "file_accesses",
    "process_spawns",
]


class AnomalyDetector:
    def __init__(self, model_file: Optional[str] = None) -> None:
        self.model_file = str(model_file) if model_file else str(default_model_file())
        self.model: Any = None
        self.trained = False
        self._means: List[float] = []
        self._stds: List[float] = []
        self._calibration: List[float] = []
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
            # Calibrate on normal samples the scoring model did not see, so the
            # reference distribution matches new traffic instead of the
            # training points the forest has already memorised.
            n = len(X)
            if n >= 20:
                rng = np.random.default_rng(42)
                order = rng.permutation(n)
                calibration: List[float] = []
                for fold in np.array_split(order, 5):
                    rest = np.setdiff1d(order, fold)
                    cal_model = IsolationForest(**params).fit(X[rest])
                    calibration.extend(float(v) for v in cal_model.decision_function(X[fold]))
            else:
                calibration = [float(v) for v in self.model.decision_function(X)]
            self._calibration = sorted(calibration)
            self.save()
        else:
            self._means = [float(X[:, i].mean()) for i in range(X.shape[1])]
            self._stds = [
                float(X[:, i].std()) if X[:, i].std() > 0 else 1.0
                for i in range(X.shape[1])
            ]
            self.trained = True

        if not self._calibration:
            # Without calibration the raw score is unbounded and a fixed
            # threshold has no stable meaning, so use the training set itself.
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

        The raw output is turned into a percentile against the calibration set,
        so the number means the same thing across models and data sets: 0.95 is
        "more unusual than 95% of normal traffic".
        """
        if not self.trained:
            return 0.5
        if not self._calibration:
            return float(1.0 / (1.0 + np.exp(self._raw_score(sample))))
        raw = self._raw_score(sample)
        below = bisect.bisect_left(self._calibration, raw)
        equal = bisect.bisect_right(self._calibration, raw) - below
        normalcy = (below + 0.5 * equal) / len(self._calibration)
        return 1.0 - normalcy

    def is_anomalous(self, sample: dict, threshold: float = 0.95) -> tuple[bool, float]:
        score = self.score(sample)
        return score >= threshold, score
