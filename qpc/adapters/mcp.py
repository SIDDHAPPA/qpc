"""MCP (Model Context Protocol) adapters: secure a server and any MCP client in one line each.

Server:
    mcp = FastMCP("tools", json_response=True)
    @mcp.tool()
    @require_peer(agent, "analyst", "ops")          # optional: per-tool authorization
    def add(a: int, b: int, ctx: Context) -> int: ...
    app = protect(mcp, agent)                       # ASGI app: serve with uvicorn/hypercorn/...

Client (official SDK):
    streamablehttp_client(url, httpx_client_factory=client_factory(me, SERVER_CARD))
LangChain / Google ADK: use `langchain_connection(...)` / `adk_connection_params(...)`."""
from __future__ import annotations

import functools
import inspect

import httpx

from ..asgi import PEER_HEADER, QPCMiddleware
from ..http import AsyncQPCTransport


def protect(server_or_app, agent, **middleware_kwargs):
    """Wrap an MCP server (FastMCP) or any ASGI app so only pinned QPC peers can talk to it."""
    app = server_or_app.streamable_http_app() if hasattr(server_or_app, "streamable_http_app") else server_or_app
    return QPCMiddleware(app, agent, **middleware_kwargs)


def client_factory(agent, server):
    """`httpx_client_factory` for the MCP SDK, LangChain adapters and Google ADK."""
    transport = AsyncQPCTransport(agent, server)  # one transport => one handshake per conversation

    def factory(headers=None, timeout=None, auth=None, **kw):
        return httpx.AsyncClient(transport=transport, headers=headers, timeout=timeout or 30,
                                 auth=auth, follow_redirects=True)
    return factory


def langchain_connection(agent, server, url: str) -> dict:
    """Entry for `MultiServerMCPClient({"name": langchain_connection(...)})`."""
    return {"transport": "streamable_http", "url": url, "httpx_client_factory": client_factory(agent, server)}


def adk_connection_params(agent, server, url: str):
    """`McpToolset(connection_params=adk_connection_params(...))` for Google ADK."""
    from google.adk.tools.mcp_tool.mcp_session_manager import StreamableHTTPConnectionParams
    return StreamableHTTPConnectionParams(url=url, httpx_client_factory=client_factory(agent, server))


def peer(ctx) -> str | None:
    """Verified fingerprint of the caller of the current MCP tool call (needs `ctx: Context`)."""
    try:
        return ctx.request_context.request.headers.get(PEER_HEADER)
    except AttributeError:
        return None


def require_peer(agent, *allowed: str):
    """Restrict a tool to callers whose pinned name or fingerprint is in `allowed`.
    The tool must declare a `ctx: Context` parameter."""
    def deco(fn):
        sig = inspect.signature(fn)
        ctx_name = next((n for n, p in sig.parameters.items()
                         if n == "ctx" or "Context" in str(p.annotation)), None)
        if ctx_name is None:
            raise TypeError("tool must take a `ctx: Context` parameter to use require_peer")

        def check(kwargs):
            fp = peer(kwargs.get(ctx_name))
            ok = {agent.trust.get(a).fingerprint if agent.trust.get(a) else a for a in allowed}
            if fp is None or fp not in ok:
                raise PermissionError("caller is not authorised for this tool")

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def wrapper(*a, **kw):
                check(sig.bind(*a, **kw).arguments); return await fn(*a, **kw)
        else:
            @functools.wraps(fn)
            def wrapper(*a, **kw):
                check(sig.bind(*a, **kw).arguments); return fn(*a, **kw)
        return wrapper
    return deco
