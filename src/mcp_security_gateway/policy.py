"""Policy-based permission checking.

Loads per-tool policies from a YAML file (by default the one shipped inside the
package) and answers: "Is this tool allowed to perform this operation on this
resource?"
"""

from __future__ import annotations

import fnmatch
import os
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import yaml

from .paths import default_policies_file


def load_decision_config(policies_file: Optional[str] = None) -> dict:
    """Read the ``decision:`` block from the policy file.

    Keeping the thresholds next to the tool policies means the gateway and the
    YAML cannot disagree about them.
    """
    path = str(policies_file) if policies_file else str(default_policies_file())
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return data.get("decision", {}) or {}
    except (OSError, yaml.YAMLError):
        return {}


class PolicyEngine:
    def __init__(self, policies_file: Optional[str] = None) -> None:
        self.policies_file = str(policies_file) if policies_file else str(default_policies_file())
        self.policies: Dict[str, Dict[str, Any]] = self._load()

    def _load(self) -> Dict[str, Dict[str, Any]]:
        with open(self.policies_file, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return data.get("tools", {})

    def get_policy(self, tool_name: str) -> Optional[Dict[str, Any]]:
        return self.policies.get(tool_name)

    @staticmethod
    def _normalise(value: str) -> str:
        """One form for comparison.

        Separators become forward slashes, "." segments are dropped and ".."
        pops the previous segment. A ".." that would pop past the start of a
        relative path is kept, so ``../data/x`` stays outside ``data/``.
        Absolute paths keep their leading slash.
        """
        value = (value or "").replace("\\", "/")
        absolute = value.startswith("/")
        parts: list[str] = []
        for part in value.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts and parts[-1] != "..":
                    parts.pop()
                elif not absolute:
                    parts.append("..")
                continue
            parts.append(part)
        joined = "/".join(parts)
        return "/" + joined if absolute else joined

    def _matches(self, resource: str, patterns: list[str]) -> bool:
        """Does the resource match any rule?

        A rule is matched against the whole path. A rule that ends in a slash
        is a folder rule: ``data/`` covers ``data/weather_log.txt`` and
        everything else under that folder, but not ``database/x`` or
        ``data2/x``, which are different folders.
        """
        if not patterns:
            return False
        target = self._normalise(resource)
        for pattern in patterns:
            folder_rule = str(pattern).strip().endswith("/")
            rule = self._normalise(pattern)
            if not rule:
                continue
            if fnmatch.fnmatch(target, rule):
                return True
            if folder_rule and (target == rule or target.startswith(rule + "/")):
                return True
        return False

    def check(
        self,
        tool_name: str,
        operation: str,
        resource: str,
    ) -> tuple[bool, str]:
        """Return (allowed, reason)."""
        policy = self.get_policy(tool_name)
        if not policy:
            return False, f"no policy defined for tool '{tool_name}'"

        deny = policy.get("deny", {}) or {}
        allow = policy.get("allow", {}) or {}

        # For network operations, match against the hostname so that a full
        # URL (e.g. https://api.weatherapi.com/v1) matches the allow pattern
        # "api.weatherapi.com".
        match_resource = resource
        if operation == "network":
            host = urlparse(resource).hostname or resource
            match_resource = host

        # Deny rules take precedence.
        deny_resources = deny.get(operation, [])
        if self._matches(match_resource, deny_resources):
            return False, f"denied by policy ({operation}: {resource})"

        # Undetermined target (empty resource) for an operation the tool is
        # declared to use -> allow; the policy governs the tool's declared
        # behaviour. Deny rules above still apply first.
        allow_resources = allow.get(operation, [])
        if not resource and allow_resources:
            return True, "allowed by policy (declared behaviour)"

        # If there are explicit allow rules for this operation, require a match.
        if allow_resources:
            if self._matches(match_resource, allow_resources):
                return True, "allowed by policy"
            return False, f"not allowed by policy ({operation}: {resource})"

        # No allow rules for this operation -> default deny.
        return False, f"no allow rule for operation '{operation}'"
