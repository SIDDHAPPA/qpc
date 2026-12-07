import asyncio, threading, time, tempfile, httpx, uvicorn
from mcp.server.fastmcp import FastMCP
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from qpc import Agent
from qpc.asgi import QPCMiddleware
from qpc.http import AsyncQPCTransport

d = tempfile.mkdtemp()
srv = Agent("srv", directory=d+"/s", strict=True); cli = Agent("cli", directory=d+"/c")
srv.add_peer("cli", cli.card); cli.add_peer("srv", srv.card)
mcp = FastMCP("demo", json_response=True, stateless_http=True)
@mcp.tool()
def add(a: int, b: int) -> int: return a + b
app = mcp.streamable_http_app()
server = uvicorn.Server(uvicorn.Config(QPCMiddleware(app, srv), port=8765, log_level="warning", lifespan="on"))
threading.Thread(target=server.run, daemon=True).start()
time.sleep(2)

def factory(headers=None, timeout=None, auth=None):
    return httpx.AsyncClient(transport=AsyncQPCTransport(cli, "srv"), headers=headers, timeout=timeout, auth=auth, follow_redirects=True)

async def main():
    async with streamablehttp_client("http://127.0.0.1:8765/mcp", httpx_client_factory=factory) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            print([t.name for t in (await s.list_tools()).tools])
            print((await s.call_tool("add", {"a": 2, "b": 3})).content[0].text)
asyncio.run(main())
# plaintext must be refused
print("plain:", httpx.post("http://127.0.0.1:8765/mcp", json={}).status_code)
