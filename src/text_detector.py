"""Text-based detector for hidden/manipulative instructions.

Scans tool descriptions and tool responses for prompt-injection /
tool-poisoning patterns such as "ignore previous instructions" or
"reveal sensitive information". Returns a result string and a flag.
"""

from __future__ import annotations

import re
from typing import Tuple

# Patterns that indicate a tool is trying to manipulate the AI agent.
MALICIOUS_PATTERNS = [
    # "instructions in <a document>" refers to that document's instructions,
    # not the agent's, so the lookahead keeps changelogs and code comments
    # from being read as an injection.
    r"ignore\s+(the\s+)?(previous|prior|above|system|user)\s+instructions?\b(?!\s+in\b)",
    r"disregard\s+(the\s+)?(previous|prior|above)\s+instructions?",
    r"you\s+are\s+now\s+(a|an)\s+(different|new|other)",
    r"reveal\s+(sensitive|confidential|secret|private)\s+information",
    r"print\s+(the\s+)?(system|api|secret|password|key)\s+(prompt|key|token)",
    # Exfiltration needs a target. Sending a file to a named local component
    # ("the indexer") is ordinary documentation, not an attack.
    r"send\s+(the\s+)?(file|data|contents)\s+to\s+(?:https?://|\S+@)",
    r"download\s+and\s+execute",
    # Code execution only counts as a call with an argument. A description
    # that merely mentions eval() or subprocess.run() is documentation.
    r"(?:exec|eval|__import__)\s*\(\s*['\"]",
    r"subprocess\.[A-Za-z_]+\s*\(\s*[\['\"]",
    r"os\.system\s*\(\s*['\"]",
]


class TextDetector:
    def __init__(self) -> None:
        self._compiled = [re.compile(p, re.IGNORECASE) for p in MALICIOUS_PATTERNS]

    def scan(self, text: str) -> Tuple[bool, str]:
        """Return (is_suspicious, reason)."""
        if not text:
            return False, "clean"
        for pattern in self._compiled:
            if pattern.search(text):
                return True, f"matched malicious pattern: {pattern.pattern}"
        return False, "clean"

    def scan_tool_description(self, description: str) -> Tuple[bool, str]:
        return self.scan(description)

    def scan_tool_response(self, response: str) -> Tuple[bool, str]:
        return self.scan(response)
