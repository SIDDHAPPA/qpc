"""Regression tests for the API-security audit findings."""
import asyncio
import sys
import time
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from qpc import Agent, Identity, TrustStore, UntrustedPeer, VerificationError
from qpc.asgi import HELLO_PATH, QPC_TYPE
from qpc.channel import ClientHandshake, server_accept
from qpc.http import SecureHTTPClient

sys.path.insert(0, str(Path(__file__).parent.parent / "examples" / "redteam"))


async def who(r):
    return JSONResponse({"peer": r.headers.get("x-qpc-peer"), "path": r.url.path})

async def slow(r):
    await asyncio.sleep(0.6)
    return PlainTextResponse("ok")

APP = Starlette(routes=[Route("/slow", slow), Route("/{p:path}", who, methods=["GET", "POST"])])


def test_plaintext_cannot_forge_peer_header_in_passthrough_mode(live):
    L = live(APP, require=False)
    assert httpx.get(L.url + "/x", headers={"x-qpc-peer": "FORGED"}).json()["peer"] is None


@pytest.mark.parametrize("method,path,headers", [
    ("GET /evil HTTP/1.1\r\nX: y", "/a", []),            # request-line smuggling
    ("GET", "/a", [("x-a", "v\r\nx-injected: 1")]),       # CRLF in header value
    ("GET", "/a", [("x-a", "v\x00")]),                    # NUL in value
    ("GET", "/a", [("bad name", "1")]),                   # invalid header name
    ("GET", "//evil.example/x", []),                      # authority confusion
    ("GET", "no-slash", []),
    ("GET", "/a b", []),                                  # raw space in target
    ("GET", "/a", [(f"x-{i}", "1") for i in range(150)]),  # header count bomb
    ("GET", "/a", [("x-big", "a" * 40_000)]),             # header size bomb
    ("TRACE", "/a", []),
])
def test_malformed_inner_requests_rejected(method, path, headers, live, agents):
    _, cli = agents
    L = live(APP)
    with pytest.raises(VerificationError):
        SecureHTTPClient(L.url, cli, server="srv").request(method, path, headers=headers)


def test_client_cannot_smuggle_peer_header_through_tunnel(live, agents):
    _, cli = agents
    L = live(APP)
    r = SecureHTTPClient(L.url, cli, server="srv").get("/x", headers=[("X-QPC-Peer", "ops-forged")])
    assert r.json()["peer"] == cli.fingerprint


def test_anonymous_server_does_not_pin_or_persist_strangers(tmp_path):
    srv = Agent("open", directory=str(tmp_path / "s"))  # TOFU agent used as a PUBLIC server
    from qpc.asgi import QPCMiddleware
    mw = QPCMiddleware(APP, srv, allow_unknown_clients=True)
    tc = TestClient(mw)
    for i in range(15):
        c = Agent(f"c{i}", directory=str(tmp_path / f"c{i}"))
        hello = ClientHandshake(c.identity, c.trust, None, srv.identity.public).hello()
        assert tc.post(HELLO_PATH, content=hello, headers={"content-type": QPC_TYPE.decode()}).status_code == 200
    assert not (tmp_path / "s" / "trust.json").exists()
    assert len(srv.trust._fps) == 0


def test_peer_cannot_evict_other_peers_sessions(live, agents, tmp_path):
    srv, a = agents
    b = Agent("b", directory=str(tmp_path / "b")); srv.add_peer("b", b.card); b.add_peer("srv", srv.card)
    L = live(APP, max_sessions=40, max_sessions_per_peer=4, hello_rate_per_ip=10000, hello_rate_global=10000)
    victim = SecureHTTPClient(L.url, b, server="srv"); victim.get("/x")
    for _ in range(60):  # attacker (a valid peer) churns handshakes
        SecureHTTPClient(L.url, a, server="srv").get("/x")
    mine = [m for m in L.mw._sessions.values() if m.peer.fingerprint == a.fingerprint]
    assert len(mine) <= 4
    assert victim.get("/x").status == 200 and victim._mux.sid in L.mw._sessions


def test_unpinned_identity_rejected_before_expensive_verification(monkeypatch):
    from qpc import sig
    calls = []
    real = sig.verify
    monkeypatch.setattr(sig, "verify", lambda *a, **k: calls.append(1) or real(*a, **k))
    srv, stranger = Identity.generate(), Identity.generate()
    hello = ClientHandshake(stranger, TrustStore(), None, srv.public).hello()
    with pytest.raises(UntrustedPeer):
        server_accept(srv, TrustStore(mode="strict"), hello)
    assert calls == []  # no ML-DSA / Ed25519 work spent on an unknown caller


def test_in_flight_cap_returns_429(live, agents):
    _, cli = agents
    L = live(APP, max_inflight_per_peer=2)

    async def go():
        from qpc.http import AsyncQPCTransport
        async with httpx.AsyncClient(transport=AsyncQPCTransport(cli, "srv"), timeout=20) as c:
            rs = await asyncio.gather(*[c.get(L.url + "/slow") for _ in range(6)], return_exceptions=True)
        return rs
    rs = asyncio.run(go())
    ok = [r for r in rs if not isinstance(r, Exception)]
    refused = [r for r in rs if isinstance(r, VerificationError) and "429" in str(r)]
    assert len(ok) >= 2 and refused


def test_websocket_message_size_capped(live, agents):
    from qpc import ws as qws
    from qpc.http import AsyncQPCTransport
    from starlette.routing import WebSocketRoute

    async def echo(w):
        await w.accept()
        while True:
            m = await w.receive()
            if m["type"] == "websocket.disconnect":
                return
            await w.send_text("n=%d" % len(m.get("text") or ""))
    _, cli = agents
    L = live(Starlette(routes=[WebSocketRoute("/ws", echo)]), max_ws_message=1024)

    async def go():
        t = AsyncQPCTransport(cli, "srv")
        async with await qws.connect(t, L.url.replace("http", "ws") + "/ws") as w:
            await w.send("a" * 100); small = await w.recv()
            await w.send("a" * 5000)
            try:
                await asyncio.wait_for(w.recv(), 3); big = "answered"
            except Exception:
                big = "closed"
        return small, big
    assert asyncio.run(go()) == ("n=100", "closed")


def test_example_tool_server_input_validation():
    from common import make_tools_app
    ledger = []
    c = TestClient(make_tools_app(lambda r: "ops", ledger))
    for bad in ({"to": "X", "amount": -500}, {"to": "X", "amount": "5"}, {"to": "X", "amount": True},
                {"to": "../etc", "amount": 5}, {"amount": 5}, []):
        r = c.post("/tools/transfer_funds", json=bad)
        assert r.status_code in (400, 422), bad
    nan = c.post("/tools/transfer_funds", content=b'{"to":"X","amount":NaN}')
    assert nan.status_code in (400, 422)
    assert ledger == []
    assert c.post("/tools/read_note", json={"id": "1"}).status_code == 422
    assert c.post("/tools/transfer_funds", content=b"{not json").status_code == 400
    assert c.post("/tools/transfer_funds", json={"to": "ACME-1", "amount": 5}).status_code == 200
