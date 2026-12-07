import asyncio

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from qpc import Agent, VerificationError
from qpc.asgi import QPCMiddleware
from qpc.http import AsyncQPCTransport, SecureHTTPClient


async def echo(request):
    return JSONResponse({"got": await request.json(), "peer": request.headers.get("x-qpc-peer")})

async def q(request):
    return PlainTextResponse(request.query_params["x"] + request.url.path)

async def boom(request):
    raise RuntimeError("secret internals")

inner_app = Starlette(routes=[Route("/echo", echo, methods=["POST"]),
                              Route("/q", q), Route("/boom", boom)])


class TCIO:  # sync I/O adapter that talks to the ASGI app in-process
    def __init__(self, app): self.c = TestClient(app, raise_server_exceptions=False)
    def get(self, url): return self.c.get(url).content
    def post(self, url, body):
        r = self.c.post(url, content=body, headers={"content-type": "application/qpc"})
        return r.status_code, r.content
    def post_stream(self, url, body):
        s, c = self.post(url, body)
        return s, iter([c])


@pytest.fixture()
def env(tmp_path):
    srv = Agent("srv", directory=str(tmp_path / "s"), strict=True)
    cli = Agent("cli", directory=str(tmp_path / "c"))
    srv.add_peer("cli", cli.card); cli.add_peer("srv", srv.card)
    return srv, cli, QPCMiddleware(inner_app, srv)


def test_roundtrip_and_peer_identity(env):
    srv, cli, app = env
    c = SecureHTTPClient("http://t", cli, server="srv", io=TCIO(app))
    r = c.post("/echo", json_body={"a": 1})
    assert r.status == 200 and r.json() == {"got": {"a": 1}, "peer": cli.fingerprint}
    assert c.get("/q?x=hi").text == "hi/q"


def test_plaintext_refused_and_wellknown(env):
    srv, cli, app = env
    tc = TestClient(app)
    assert tc.post("/echo", json={"a": 1}).status_code == 426
    assert tc.get("/.well-known/qpc").text == srv.card


def test_unknown_client_rejected_without_detail(env, tmp_path):
    srv, _, app = env
    stranger = Agent("x", directory=str(tmp_path / "x"))
    stranger.add_peer("srv", srv.card)
    c = SecureHTTPClient("http://t", stranger, server="srv", io=TCIO(app))
    with pytest.raises(VerificationError, match="403"):
        c.get("/q?x=1")


def test_server_errors_do_not_leak(env):
    _, cli, app = env
    c = SecureHTTPClient("http://t", cli, server="srv", io=TCIO(app))
    r = c.get("/boom")
    assert r.status == 500 and b"secret" not in r.body


def test_tampered_and_swapped_response(env, tmp_path):
    srv, cli, app = env
    io = TCIO(app)

    class Bad(TCIO):
        def post(self, url, body):
            s, out = io.post(url, body)
            return s, out[:100] + bytes([out[100] ^ 1]) + out[101:]
    c = SecureHTTPClient("http://t", cli, server="srv", io=Bad(app), stateless=True)
    with pytest.raises(VerificationError):
        c.get("/q?x=1")


def test_response_bound_to_request(env):
    srv, cli, app = env
    io = TCIO(app)
    c = SecureHTTPClient("http://t", cli, server="srv", io=io, stateless=True)
    _, out = io.post("http://t/__qpc__", c._ensure().prepare("GET", "/q?x=1", [], b"")[0])

    class Replay(TCIO):
        def post(self, url, body): return 200, out  # response for a different request
    c2 = SecureHTTPClient("http://t", cli, server="srv", io=Replay(app), stateless=True)
    with pytest.raises(VerificationError):
        c2.get("/q?x=1")


def test_tofu_server_rejected_by_default(tmp_path):
    with pytest.raises(ValueError):
        QPCMiddleware(inner_app, Agent("t", directory=str(tmp_path)))


def test_httpx_async_transport(env):
    srv, cli, app = env

    async def go():
        t = AsyncQPCTransport(cli, "srv", inner=httpx.ASGITransport(app=app))
        async with httpx.AsyncClient(transport=t, base_url="http://t") as c:
            r = await c.post("/echo", json={"z": 2})
            return r.status_code, r.json()
    s, j = asyncio.run(go())
    assert s == 200 and j["got"] == {"z": 2}
