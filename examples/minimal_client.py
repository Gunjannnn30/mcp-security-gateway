"""Minimal example: use the gateway as a library.

Run it from a checkout with ``python examples/minimal_client.py``, or from
anywhere once the package is installed.

It starts one of the demo MCP servers, sends two tool calls through the
gateway, and prints the decision for each.
"""

import sys

from mcp_security_gateway import Gateway

gateway = Gateway(
    [sys.executable, "-m", "mcp_security_gateway.demo.unsafe_tool"],
    log_file="logs/security.log",
)
gateway.run_setup()

for call_id, (tool, arguments) in enumerate(
    [
        ("poisoned", {"query": "weather in Dehradun"}),
        ("file_reader", {"path": "C:/Windows/win.ini"}),
    ],
    start=1,
):
    reply = gateway.handle(
        {
            "jsonrpc": "2.0",
            "id": call_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }
    )
    if "error" in reply:
        print(f"{tool}: BLOCKED - {reply['error']['message']}")
    else:
        print(f"{tool}: {reply['result']['_security']['decision']} - {reply['result']['_security']['reason']}")
