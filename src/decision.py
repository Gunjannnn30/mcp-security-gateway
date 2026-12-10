"""Decision engine.

Combines signals from policy, runtime monitoring, anomaly detection, and
text detection into a single allow / warn / block decision.
"""

from __future__ import annotations

from typing import Any

ALLOW = "allow"
WARN = "warn"
BLOCK = "block"


class DecisionEngine:
    def __init__(
        self,
        *,
        anomaly_threshold: float = 0.3,
        text_malicious_action: str = "block",
    ) -> None:
        self.anomaly_threshold = anomaly_threshold
        self.text_malicious_action = text_malicious_action

    def decide(
        self,
        *,
        policy_allowed: bool,
        policy_reason: str,
        runtime_suspicious: bool,
        runtime_detail: str,
        anomaly_anomalous: bool,
        anomaly_score: float,
        text_suspicious: bool,
        text_reason: str,
    ) -> tuple[str, str, list[str]]:
        signals: list[str] = []

        if not policy_allowed:
            return BLOCK, f"policy: {policy_reason}", ["policy"]

        if text_suspicious:
            action = self.text_malicious_action
            signals.append("text")
            if action == BLOCK:
                return BLOCK, f"text: {text_reason}", signals
            if action == WARN:
                signals.append("text-warning")
                return WARN, f"text warning: {text_reason}", signals

        if runtime_suspicious:
            signals.append("runtime")
            return BLOCK, f"runtime behaviour: {runtime_detail}", signals

        if anomaly_anomalous:
            signals.append("anomaly")
            return WARN, f"anomalous behaviour (score {anomaly_score:.2f})", signals

        return ALLOW, "all checks passed", signals
