"""HTTP + SSE transport for the MCP Security Gateway.

Endpoints:
  POST /mcp          - send a JSON-RPC message to the gateway
  GET  /mcp/sse      - SSE stream that holds a session open
  GET  /health       - simple health check

Starlette, uvicorn and anyio are optional dependencies:

    pip install "mcp-security-gateway[http]"

Run it with ``mcp-security-gateway serve`` (or
``uvicorn mcp_security_gateway.http_server:app``).
"""

from __future__ import annotations

import os
import uuid
from typing import Any, Dict, List, Optional

from .gateway import Gateway

SESSIONS: Dict[str, Dict[str, Any]] = {}


def _downstream_cmd() -> Optional[List[str]]:
    from .cli import resolve_downstream

    return resolve_downstream(None)


def create_app():
    """Build the Starlette app. Imported here so the extra stays optional."""
    try:
        import anyio
        from starlette.applications import Starlette
        from starlette.requests import Request
        from starlette.responses import JSONResponse, PlainTextResponse, StreamingResponse
        from starlette.routing import Route
    except ImportError as exc:  # pragma: no cover - depends on install extras
        raise RuntimeError(
            "The HTTP transport needs extra packages. Install them with: "
            'pip install "mcp-security-gateway[http]"'
        ) from exc

    lock = anyio.Lock()

    async def _get_gateway(session_id: str) -> Gateway:
        async with lock:
            entry = SESSIONS.get(session_id)
            if entry is None:
                gateway = Gateway(_downstream_cmd())
                await anyio.to_thread.run_sync(gateway.run_setup)
                SESSIONS[session_id] = {"gateway": gateway}
            return SESSIONS[session_id]["gateway"]

    async def health(request: Request) -> Any:
        return PlainTextResponse("ok")

    async def mcp_post(request: Request) -> Any:
        body = await request.json()
        session_id = request.query_params.get("session_id") or str(uuid.uuid4())

        gateway = await _get_gateway(session_id)
        reply = gateway.handle(body)

        if reply is None:
            return JSONResponse({"jsonrpc": "2.0", "id": body.get("id"), "status": "accepted"})

        return JSONResponse(reply)

    async def mcp_sse(request: Request) -> Any:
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

    return Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/mcp", mcp_post, methods=["POST", "OPTIONS"]),
            Route("/mcp/sse", mcp_sse, methods=["GET"]),
        ]
    )


def __getattr__(name: str):
    """Build ``app`` on first use so ``uvicorn module:app`` keeps working."""
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main(host: str = "0.0.0.0", port: Optional[int] = None) -> None:
    try:
        import uvicorn
    except ImportError as exc:  # pragma: no cover - depends on install extras
        raise RuntimeError(
            "The HTTP transport needs extra packages. Install them with: "
            'pip install "mcp-security-gateway[http]"'
        ) from exc

    if port is None:
        port = int(os.environ.get("PORT", "8000"))
    print(f"[http] MCP Security Gateway on http://{host}:{port}", flush=True)
    uvicorn.run(create_app(), host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
