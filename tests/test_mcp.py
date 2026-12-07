"""Official MCP SDK (1.x) over QPC sessions, in both JSON and SSE response modes."""
import asyncio

import httpx
import pytest

fastmcp = pytest.importorskip("mcp.server.fastmcp")
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamablehttp_client  # noqa: E402

from qpc.http import AsyncQPCTransport  # noqa: E402


@pytest.mark.parametrize("json_response", [True, False], ids=["json", "sse"])
def test_mcp_roundtrip(json_response, live, agents):
    _, cli = agents
    server = fastmcp.FastMCP("demo", json_response=json_response, stateless_http=True)

    @server.tool()
    def add(a: int, b: int) -> int:
        return a + b

    L = live(server.streamable_http_app())
    transport = AsyncQPCTransport(cli, "srv")

    def factory(headers=None, timeout=None, auth=None):
        return httpx.AsyncClient(transport=transport, headers=headers, timeout=timeout,
                                 auth=auth, follow_redirects=True)

    async def go():
        async with streamablehttp_client(L.url + "/mcp", httpx_client_factory=factory) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize()
                tools = [t.name for t in (await s.list_tools()).tools]
                res = await s.call_tool("add", {"a": 2, "b": 3})
                return tools, res.content[0].text
    assert asyncio.run(asyncio.wait_for(go(), 30)) == (["add"], "5")
    assert len(L.mw._sessions) == 1  # whole MCP conversation on ONE handshake
    assert httpx.post(L.url + "/mcp", json={}).status_code == 426
