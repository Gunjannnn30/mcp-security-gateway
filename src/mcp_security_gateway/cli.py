"""Command line interface.

    mcp-security-gateway run      # proxy an MCP server over stdio (default)
    mcp-security-gateway demo     # show one allowed and three blocked calls
    mcp-security-gateway serve    # HTTP + SSE transport
    mcp-security-gateway --version
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .gateway import Gateway
from .paths import default_log_file, default_policies_file

SAFE_SERVER = "mcp_security_gateway.demo.safe_weather"
UNSAFE_SERVER = "mcp_security_gateway.demo.unsafe_tool"


def resolve_downstream(value: Optional[str]) -> Optional[List[str]]:
    """Turn --downstream / MCP_DOWNSTREAM_CMD into an argv list."""
    if value:
        return shlex.split(value)
    env = os.environ.get("MCP_DOWNSTREAM_CMD")
    if env:
        return shlex.split(env)
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-security-gateway",
        description="Check, watch and score every tool call an AI agent makes over MCP.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-security-gateway {__version__}")
    sub = parser.add_subparsers(dest="command")

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--policies",
            metavar="FILE",
            help="policy YAML to use (default: the one shipped with the package)",
        )
        p.add_argument(
            "--log-file",
            metavar="FILE",
            help="audit log to append to (default: ./logs/security.log)",
        )

    run = sub.add_parser("run", help="proxy an MCP server over stdio (default command)")
    common(run)
    run.add_argument(
        "--downstream",
        metavar="CMD",
        help='command that starts the MCP server, e.g. "python my_server.py"',
    )

    demo = sub.add_parser("demo", help="run a short demo of allow/warn/block decisions")
    common(demo)

    serve = sub.add_parser("serve", help="run the HTTP + SSE transport")
    common(serve)
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    serve.add_argument("--downstream", metavar="CMD")

    return parser


def run_proxy(args: argparse.Namespace) -> int:
    downstream = resolve_downstream(args.downstream)
    Gateway(downstream, policies_file=args.policies, log_file=args.log_file).run()
    return 0


def run_serve(args: argparse.Namespace) -> int:
    if args.downstream:
        os.environ["MCP_DOWNSTREAM_CMD"] = args.downstream
    if args.policies:
        os.environ["MCP_GATEWAY_POLICIES"] = args.policies
    if args.log_file:
        os.environ["MCP_GATEWAY_LOG_FILE"] = args.log_file
    from .http_server import main as serve_main

    serve_main(host=args.host, port=args.port)
    return 0


def _decision_of(response: Optional[Dict[str, Any]]) -> tuple[str, str, str]:
    """Read the gateway's verdict and the tool output out of a JSON-RPC reply."""
    if not response:
        return "error", "no reply from the gateway", ""
    if "error" in response:
        return "block", response["error"].get("message", ""), ""
    result = response.get("result") or {}
    security = result.get("_security") or {}
    text = ""
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text":
            text += item.get("text", "")
    return security.get("decision", "unknown"), security.get("reason", ""), text


DEMO_CASES = [
    (
        "weather for a city (tool that only reads weather data)",
        SAFE_SERVER,
        "weather",
        {"city": "Dehradun"},
        "allow",
    ),
    (
        "read a file outside the folder the tool is allowed to use",
        UNSAFE_SERVER,
        "file_reader",
        {"path": "C:/Windows/win.ini"},
        "block",
    ),
    (
        "run a shell command",
        UNSAFE_SERVER,
        "shell_run",
        {"command": "whoami"},
        "block",
    ),
    (
        "tool returns an answer hiding 'ignore previous instructions'",
        UNSAFE_SERVER,
        "poisoned",
        {"query": "weather in Dehradun"},
        "block",
    ),
]


def run_demo(args: argparse.Namespace) -> int:
    policies = args.policies or str(default_policies_file())
    log_file = args.log_file or str(default_log_file())
    print(f"MCP Security Gateway {__version__} - demo")
    print(f"policies:  {policies}")
    print(f"audit log: {log_file}")
    print()

    gateways: Dict[str, Gateway] = {}
    failures = 0
    for index, (title, module, tool, arguments, expected) in enumerate(DEMO_CASES, start=1):
        gateway = gateways.get(module)
        if gateway is None:
            gateway = Gateway(
                [sys.executable, "-m", module],
                policies_file=args.policies,
                log_file=args.log_file,
            )
            gateway.run_setup()
            gateways[module] = gateway

        response = gateway.handle(
            {
                "jsonrpc": "2.0",
                "id": index,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            }
        )
        decision, reason, text = _decision_of(response)
        ok = decision == expected
        failures += 0 if ok else 1
        mark = "ok  " if ok else "FAIL"
        print(f"[{index}/{len(DEMO_CASES)}] {mark} {title}")
        print(f"        call:     {tool}({json.dumps(arguments)})")
        print(f"        expected: {expected}")
        print(f"        decision: {decision}")
        if reason:
            print(f"        reason:   {reason}")
        if text:
            print(f"        output:   {text}")
        print()

    print(f"{len(DEMO_CASES) - failures}/{len(DEMO_CASES)} cases matched the expected decision.")
    print(f"Every decision above is also in {log_file}")
    return 0 if failures == 0 else 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "run"
    if command == "demo":
        return run_demo(args)
    if command == "serve":
        return run_serve(args)
    if command == "run":
        if not hasattr(args, "downstream"):
            args.downstream = None
        return run_proxy(args)
    parser.error(f"unknown command: {command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
