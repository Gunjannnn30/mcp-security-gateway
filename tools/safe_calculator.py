"""Compatibility shim.

The demo MCP servers now live inside the installed package
(mcp_security_gateway.demo.safe_calculator). This file keeps the old
``python tools/safe_calculator.py`` command working from a repository checkout.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from mcp_security_gateway.demo.safe_calculator import main  # noqa: E402

if __name__ == "__main__":
    main()
