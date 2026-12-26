"""Machine-learning based behavioural anomaly detector.

Learns normal tool behaviour from collected features and assigns an anomaly
score to new activity. Treated as an additional signal, never the sole
reason to block.
"""

from __future__ import annotations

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
        self._use_sklearn = _SKLEARN
        self._load()

    def _load(self) -> None:
        if os.path.exists(self.model_file) and self._use_sklearn:
            try:
                import joblib

                self.model = joblib.load(self.model_file)
                self.trained = True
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
                joblib.dump(self.model, self.model_file)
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

            self.model = IsolationForest(
                n_estimators=100, contamination=0.1, random_state=42
            )
            self.model.fit(X)
            self.trained = True
            self.save()
        else:
            self._means = [float(X[:, i].mean()) for i in range(X.shape[1])]
            self._stds = [
                float(X[:, i].std()) if X[:, i].std() > 0 else 1.0
                for i in range(X.shape[1])
            ]
            self.trained = True

    def _sklearn_score(self, sample: dict) -> float:
        X = np.array([self.features_from_dict(sample)], dtype=float)
        raw = float(self.model.decision_function(X)[0])
        return float(1.0 / (1.0 + np.exp(-raw)))

    def _stat_score(self, sample: dict) -> float:
        vals = self.features_from_dict(sample)
        total_z = 0.0
        for i, v in enumerate(vals):
            z = abs(v - self._means[i]) / self._stds[i]
            total_z += z
        avg_z = total_z / len(vals) if vals else 0.0
        return float(np.exp(-avg_z / 2.0))

    def score(self, sample: dict) -> float:
        if not self.trained:
            return 0.5
        if self._use_sklearn and self.model is not None:
            return self._sklearn_score(sample)
        return self._stat_score(sample)

    def is_anomalous(self, sample: dict, threshold: float = 0.3) -> tuple[bool, float]:
        score = self.score(sample)
        return score < threshold, score
