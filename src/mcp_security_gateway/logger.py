"""Security event logger.

Writes one JSON object per line to an audit log (logs/security.log in the
current directory by default) so the project can answer why a specific action
was allowed or blocked.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from .paths import default_log_file


class SecurityLogger:
    def __init__(self, log_file: Optional[str] = None) -> None:
        self.log_file = str(log_file) if log_file else str(default_log_file())
        parent = os.path.dirname(self.log_file)
        if parent:
            os.makedirs(parent, exist_ok=True)

    def log(self, event: Dict[str, Any]) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **event,
        }
        with open(self.log_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def security_event(
        self,
        *,
        tool: str,
        operation: str,
        decision: str,
        reason: str,
        policy_result: str = "",
        runtime_event: str = "",
        anomaly_score: float | None = None,
        text_result: str = "",
        extra: Dict[str, Any] | None = None,
    ) -> None:
        self.log(
            {
                "tool": tool,
                "operation": operation,
                "decision": decision,
                "reason": reason,
                "policy_result": policy_result,
                "runtime_event": runtime_event,
                "anomaly_score": anomaly_score,
                "text_result": text_result,
                **(extra or {}),
            }
        )
