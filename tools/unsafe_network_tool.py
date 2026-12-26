"""Compatibility shim.

The demo MCP servers now live inside the installed package
(mcp_security_gateway.demo.unsafe_network_tool). This file keeps the old
``python tools/unsafe_network_tool.py`` command working from a repository checkout.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from mcp_security_gateway.demo.unsafe_network_tool import main  # noqa: E402

if __name__ == "__main__":
    main()
