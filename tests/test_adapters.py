import asyncio
import inspect
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

from qpc import Agent
from qpc.adapters import mcp as qmcp
from qpc.adapters.tools import RemoteTools
from qpc.sidecar import local_proxy_app, upstream_app
import threading
import uvicorn


class Live:
    """Serve ANY ASGI app (no QPC wrapping) on a free port."""

    def __init__(self, app):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]; s.close()
        self.server = uvicorn.Server(uvicorn.Config(app, port=self.port, log_level="error"))
        self.thread = threading.Thread(target=self.server.run, daemon=True); self.thread.start()
        for _ in range(100):
            if self.server.started:
                break
            time.sleep(0.05)

    url = property(lambda self: f"http://127.0.0.1:{self.port}")

    def stop(self):
        self.server.should_exit = True; self.thread.join(5)

fastmcp = pytest.importorskip("mcp.server.fastmcp")
from mcp.server.fastmcp import Context  # noqa: E402


def make_mcp(agent, json_response=True):
    server = fastmcp.FastMCP("t", json_response=json_response, stateless_http=True)

    @server.tool()
    @qmcp.require_peer(agent, "cli")
    def add(a: int, b: int, ctx: Context) -> int:
        """Add two ints (cli only)."""
        return a + b

    @server.tool()
    @qmcp.require_peer(agent, "somebody-else")
    async def secret(ctx: Context) -> str:
        """Nobody we know may call this."""
        return "x"

    @server.tool()
    def whoami(ctx: Context) -> str:
        return qmcp.peer(ctx) or "none"
    return server


def _live(app, agents):
    # protect() already wrapped with QPCMiddleware; serve it directly
    import socket as s, threading, uvicorn
    so = s.socket(); so.bind(("127.0.0.1", 0)); port = so.getsockname()[1]; so.close()
    srv = uvicorn.Server(uvicorn.Config(app, port=port, log_level="error"))
    th = threading.Thread(target=srv.run, daemon=True); th.start()
    for _ in range(100):
        if srv.started: break
        time.sleep(0.05)
    return port, srv, th


@pytest.mark.parametrize("json_response", [True, False], ids=["json", "sse"])
def test_mcp_decorator_and_peer_authorization(json_response, agents):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client
    srv, cli = agents
    port, server, th = _live(qmcp.protect(make_mcp(srv, json_response), srv), agents)
    try:
        async def go():
            async with streamablehttp_client(f"http://127.0.0.1:{port}/mcp",
                                             httpx_client_factory=qmcp.client_factory(cli, "srv")) as (r, w, _):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    tools = sorted(t.name for t in (await s.list_tools()).tools)
                    add = await s.call_tool("add", {"a": 2, "b": 3})
                    sec = await s.call_tool("secret", {})
                    who = await s.call_tool("whoami", {})
                    return tools, add.content[0].text, sec.isError, who.content[0].text
        tools, added, sec_err, who = asyncio.run(asyncio.wait_for(go(), 30))
        assert tools == ["add", "secret", "whoami"] and added == "5" and sec_err is True
        assert who == cli.fingerprint
        assert httpx.post(f"http://127.0.0.1:{port}/mcp", json={}).status_code == 426
    finally:
        server.should_exit = True; th.join(5)


def test_langchain_and_adk_use_the_same_factory(agents):
    from langchain_mcp_adapters.client import MultiServerMCPClient
    srv, cli = agents
    port, server, th = _live(qmcp.protect(make_mcp(srv), srv), agents)
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        async def lc():
            client = MultiServerMCPClient({"t": qmcp.langchain_connection(cli, "srv", url)})
            tools = {t.name: t for t in await client.get_tools()}
            out = await tools["add"].ainvoke({"a": 20, "b": 22})
            return sorted(tools), str(out)
        names, out = asyncio.run(asyncio.wait_for(lc(), 40))
        assert names == ["add", "secret", "whoami"] and "42" in out

        async def adk():
            from google.adk.tools.mcp_tool.mcp_toolset import McpToolset
            ts = McpToolset(connection_params=qmcp.adk_connection_params(cli, "srv", url))
            try:
                return sorted(t.name for t in await ts.get_tools())
            finally:
                await ts.close()
        assert asyncio.run(asyncio.wait_for(adk(), 40)) == ["add", "secret", "whoami"]
    finally:
        server.should_exit = True; th.join(5)


def test_remote_function_tools_for_adk_langchain_gemini(live, agents):
    from qpc.asgi import QPCMiddleware  # noqa: F401
    srv, cli = agents

    async def add(r):
        b = await r.json(); return JSONResponse({"sum": b["a"] + b["b"], "peer": r.headers["x-qpc-peer"]})
    async def find(r):
        return JSONResponse({"q": r.query_params["q"]})
    L = live(Starlette(routes=[Route("/tools/add", add, methods=["POST"]), Route("/tools/find", find)]))
    rt = RemoteTools(cli, L.url, "srv")
    f_add = rt.function("add", "Add two integers.", {"a": int, "b": int})
    f_find = rt.function("find", "Search.", {"q": str}, method="GET")
    assert f_add(a=1, b=2) == {"sum": 3, "peer": cli.fingerprint} and f_find(q="x y") == {"q": "x y"}
    assert list(inspect.signature(f_add).parameters) == ["a", "b"] and f_add.__doc__ == "Add two integers."
    # frameworks build their JSON-schema declarations from name/doc/annotations
    decl = rt.adk(f_add)._get_declaration()
    props = decl.parameters.properties if decl.parameters else decl.parameters_json_schema["properties"]
    assert decl.name == "add" and set(props) == {"a", "b"}
    lc = rt.langchain(f_add)
    assert lc.name == "add" and lc.invoke({"a": 4, "b": 5})["sum"] == 9
    from google.genai import types
    assert types.FunctionDeclaration.from_callable_with_api_option(callable=f_add, api_option="VERTEX_AI").name == "add" \
        if hasattr(types.FunctionDeclaration, "from_callable_with_api_option") else True


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def test_sidecars_secure_an_unmodified_service_both_directions(agents, tmp_path):
    """plain client -> `qpc proxy` -> QPC -> `qpc serve` -> plain legacy service (no code changes anywhere)."""
    import threading, uvicorn
    srv, cli = agents

    async def hello(r):
        return JSONResponse({"msg": "hi", "peer": r.headers.get("x-qpc-peer"), "q": r.query_params.get("q")})
    async def echo(r):
        return JSONResponse({"n": len(await r.body())})
    async def sse(r):
        async def g():
            for i in range(3):
                yield f"data: {i}\n\n".encode(); await asyncio.sleep(0.3)
        return StreamingResponse(g(), media_type="text/event-stream")
    legacy = Live(Starlette(routes=[Route("/hello", hello), Route("/echo", echo, methods=["POST"]), Route("/sse", sse)]))
    from qpc.asgi import QPCMiddleware
    front = Live(QPCMiddleware(upstream_app(legacy.url), srv))              # qpc serve
    proxy = Live(local_proxy_app(cli, front.url, "srv"))                    # qpc proxy
    try:
        with httpx.Client(timeout=30) as c:                                  # an ordinary client
            r = c.get(proxy.url + "/hello?q=7").json()
            assert r["msg"] == "hi" and r["q"] == "7" and r["peer"] == cli.fingerprint
            assert c.post(proxy.url + "/echo", content=b"z" * 3_000_000).json() == {"n": 3_000_000}
            t0, first = time.time(), None
            chunks = []
            with c.stream("GET", proxy.url + "/sse") as s:
                for ch in s.iter_bytes():
                    chunks.append((time.time() - t0, ch))
            assert b"".join(ch for _, ch in chunks) == b"data: 0\n\ndata: 1\n\ndata: 2\n\n"
            assert chunks[0][0] < 0.6 < chunks[-1][0]  # streamed, not buffered
            assert httpx.get(front.url + "/hello").status_code == 426        # direct plaintext refused
    finally:
        for l in (proxy, front, legacy):
            l.stop()


def test_cli_serve_and_proxy_commands(tmp_path):
    """The actual `qpc serve` / `qpc proxy` binaries, as a user would run them."""
    import os
    env = dict(os.environ, QPC_HOME=str(tmp_path / "home"))
    exe = str(Path(sys.executable).with_name("qpc"))
    run = lambda *a, inp=None: subprocess.run([exe, *a], env=env, input=inp, text=True, capture_output=True, check=True).stdout
    # two identities sharing one home dir under different names
    run("init", "server"); run("init", "agent")
    scard, acard = run("card", "server").strip(), run("card", "agent").strip()
    run("trust", "agent", acard, "--as", "server"); run("trust", "server", scard, "--as", "agent")

    async def legacy(scope, receive, send):
        if scope["type"] != "http":
            return
        await receive()
        body = json.dumps({"peer": dict(scope["headers"]).get(b"x-qpc-peer", b"").decode()}).encode()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": body})
    L = Live(legacy)
    sp, pp = _free_port(), _free_port()
    procs = [subprocess.Popen([exe, "serve", "--upstream", L.url, "--as", "server", "--listen", f"127.0.0.1:{sp}"], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
             subprocess.Popen([exe, "proxy", "--to", f"http://127.0.0.1:{sp}", "--server", "server", "--as", "agent",
                               "--listen", f"127.0.0.1:{pp}"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    try:
        for port in (sp, pp):
            for _ in range(100):
                try: socket.create_connection(("127.0.0.1", port), 0.2).close(); break
                except OSError: time.sleep(0.1)
        got = httpx.get(f"http://127.0.0.1:{pp}/who", timeout=30).json()
        assert len(got["peer"]) == 64          # the legacy service saw the verified fingerprint
        assert httpx.get(f"http://127.0.0.1:{sp}/who").status_code == 426
    finally:
        for p in procs:
            p.terminate()
        L.stop()


def test_sidecars_relay_websockets_both_directions(agents):
    """plain ws client -> `qpc proxy` -> QPC -> `qpc serve` -> plain ws service; peer is verified."""
    import websockets
    from starlette.routing import WebSocketRoute
    from qpc.asgi import QPCMiddleware
    srv, cli = agents

    async def echo_ws(ws):
        await ws.accept()
        await ws.send_text("peer:" + (ws.headers.get("x-qpc-peer") or ""))
        while True:
            m = await ws.receive()
            if m["type"] == "websocket.disconnect":
                return
            if m.get("text") is not None:
                await ws.send_text("echo:" + m["text"])
            else:
                await ws.send_bytes(m["bytes"][::-1])
    legacy = Live(Starlette(routes=[WebSocketRoute("/ws", echo_ws)]))
    front = Live(QPCMiddleware(upstream_app(legacy.url), srv))
    proxy = Live(local_proxy_app(cli, front.url, "srv"))

    async def go():
        async with websockets.connect(proxy.url.replace("http", "ws") + "/ws?x=1") as w:
            assert await w.recv() == "peer:" + cli.fingerprint
            await w.send("hi"); assert await w.recv() == "echo:hi"
            await w.send(b"abc"); assert await w.recv() == b"cba"
            await w.send(b"z" * 500_000); assert len(await w.recv()) == 500_000
        with pytest.raises(Exception):  # direct plaintext ws to the front door is refused
            async with websockets.connect(front.url.replace("http", "ws") + "/ws") as w:
                await w.recv()
    try:
        asyncio.run(go())
    finally:
        for l in (proxy, front, legacy):
            l.stop()
