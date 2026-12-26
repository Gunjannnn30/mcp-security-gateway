"""MCP Security Gateway.

A security layer that sits between an AI agent and its MCP tools. Every tool
call is checked against a policy file, scanned for hidden instructions, watched
while it runs, and scored against learned normal behaviour. The gateway then
returns one decision: allow, warn or block, and writes the reason to an audit
log.
"""

from __future__ import annotations

__version__ = "1.0.0"

__all__ = ["__version__", "Gateway"]


def __getattr__(name: str):
    """Import the gateway lazily so ``--version`` and metadata stay cheap."""
    if name == "Gateway":
        from .gateway import Gateway

        return Gateway
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
