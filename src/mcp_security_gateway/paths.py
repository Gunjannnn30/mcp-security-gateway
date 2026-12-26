"""Default file locations used by the gateway.

Every path can be overridden with an environment variable, so an installed
copy never has to write inside its own package directory.

===========================  ==========================================
Environment variable         What it controls
===========================  ==========================================
MCP_GATEWAY_POLICIES         policy YAML file
MCP_GATEWAY_LOG_FILE         audit log file (JSON lines)
MCP_GATEWAY_MODEL_FILE       saved anomaly-detection model
MCP_DOWNSTREAM_CMD           command that starts the downstream MCP server
===========================  ==========================================
"""

from __future__ import annotations

import os
from pathlib import Path

PACKAGE = "mcp_security_gateway"
DEFAULT_POLICY_RESOURCE = "data/policies.yaml"


def _from_env(name: str) -> Path | None:
    raw = os.environ.get(name)
    return Path(raw).expanduser() if raw else None


def default_policies_file() -> Path:
    """The policy file shipped inside the package."""
    override = _from_env("MCP_GATEWAY_POLICIES")
    if override:
        return override
    try:
        from importlib.resources import files

        return Path(str(files(PACKAGE).joinpath(DEFAULT_POLICY_RESOURCE)))
    except Exception:  # pragma: no cover - very old/odd installs
        return Path(__file__).resolve().parent / "data" / "policies.yaml"


def default_log_file() -> Path:
    """Audit log location: ./logs/security.log unless overridden."""
    return _from_env("MCP_GATEWAY_LOG_FILE") or Path.cwd() / "logs" / "security.log"


def default_model_file() -> Path:
    """Anomaly model location: ./models/anomaly_model.joblib unless overridden."""
    return (
        _from_env("MCP_GATEWAY_MODEL_FILE")
        or Path.cwd() / "models" / "anomaly_model.joblib"
    )
