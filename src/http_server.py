"""HTTP + SSE transport for the MCP Security Gateway.

Endpoints:
  POST /mcp          - send a JSON-RPC message to the gateway
  GET  /mcp/sse      - SSE stream that holds a session open
  GET  /health       - simple health check
"""

from __future__ import annotations

import os
import sys
import uuid
from typing import Any, Dict, List, Optional

import anyio
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, StreamingResponse
from starlette.routing import Route

_src_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)))
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from gateway import Gateway

SESSIONS: Dict[str, Dict[str, Any]] = {}
SESSIONS_LOCK = anyio.Lock()


def _downstream_cmd() -> List[str]:
    cmd = os.environ.get("MCP_DOWNSTREAM_CMD")
    return cmd.split() if cmd else ["python", os.path.join("tools", "safe_weather.py")]


async def _get_gateway(session_id: str) -> Gateway:
    async with SESSIONS_LOCK:
        entry = SESSIONS.get(session_id)
        if entry is None:
            gateway = Gateway(_downstream_cmd())
            await anyio.to_thread.run_sync(gateway.run_setup)
            SESSIONS[session_id] = {"gateway": gateway}
        return SESSIONS[session_id]["gateway"]


def handle_message(gateway: Gateway, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    return gateway.handle(message)


async def health(request: Request) -> PlainTextResponse:
    return PlainTextResponse("ok")


async def mcp_post(request: Request) -> JSONResponse:
    body = await request.json()
    session_id = request.query_params.get("session_id") or str(uuid.uuid4())

    gateway = await _get_gateway(session_id)
    reply = handle_message(gateway, body)

    if reply is None:
        return JSONResponse({"jsonrpc": "2.0", "id": body.get("id"), "status": "accepted"})

    return JSONResponse(reply)


async def mcp_sse(request: Request) -> StreamingResponse:
    session_id = request.query_params.get("session_id") or str(uuid.uuid4())
    await _get_gateway(session_id)

    async def event_stream() -> Any:
        yield f": session {session_id}\n\n"
        while True:
            await anyio.sleep(30)
            yield f": keep-alive {session_id}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


app = Starlette(
    routes=[
        Route("/health", health, methods=["GET"]),
        Route("/mcp", mcp_post, methods=["POST", "OPTIONS"]),
        Route("/mcp/sse", mcp_sse, methods=["GET"]),
    ]
)


def main() -> None:
    import uvicorn

    port = int(os.environ.get("PORT", "8000"))
    print(f"[http] MCP Security Gateway on http://0.0.0.0:{port}", flush=True)
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")


if __name__ == "__main__":
    main()
