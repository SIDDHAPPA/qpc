"""Regression tests for the independent (fresh-context) review's findings F1-F11."""
import asyncio
import socket
import time

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

from qpc import Agent, Identity, TrustStore, VerificationError, envelope
from qpc.channel import ClientHandshake, server_accept
from qpc.http import AsyncQPCTransport, SecureHTTPClient
from qpc.wsgi import WSGIAdapter


# --- F1 -------------------------------------------------------------------------------
def django_style(scope):
    """What WSGI/Django do: '-' and '_' in header names both become the same key."""
    out = {}
    for k, v in scope["headers"]:
        out["HTTP_" + k.decode().upper().replace("-", "_")] = v.decode()
    return out


async def echo_norm(scope, receive, send):
    if scope["type"] != "http":
        return
    await receive()
    import json
    body = json.dumps({"peer": django_style(scope).get("HTTP_X_QPC_PEER")}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})


def test_f1_underscore_variant_cannot_spoof_peer_plaintext(live):
    L = live(echo_norm, require=False)
    r = httpx.get(L.url + "/x", headers={"x_qpc_peer": "ADMIN"})
    assert r.json()["peer"] is None


def test_f1_underscore_variant_rejected_inside_tunnel(live, agents):
    _, cli = agents
    L = live(echo_norm)
    with pytest.raises(VerificationError):
        SecureHTTPClient(L.url, cli, server="srv").get("/x", headers=[("x_qpc_peer", "ADMIN")])
    assert SecureHTTPClient(L.url, cli, server="srv").get("/x").json()["peer"] == cli.fingerprint


def test_f1_wsgi_ignores_underscore_headers(live, agents):
    def app(environ, start_response):
        start_response("200 OK", [("content-type", "text/plain")])
        return [str(environ.get("HTTP_X_QPC_PEER")).encode()]
    L = live(WSGIAdapter(app), require=False)
    assert httpx.get(L.url + "/x", headers={"x_qpc_peer": "ADMIN"}).text == "None"


# --- F7 -------------------------------------------------------------------------------
def test_f7_wsgi_does_not_double_decode(live, agents):
    _, cli = agents
    seen = {}

    def app(environ, start_response):
        seen["p"] = environ["PATH_INFO"]
        start_response("200 OK", [("content-type", "text/plain")])
        return [b"ok"]
    L = live(WSGIAdapter(app))
    SecureHTTPClient(L.url, cli, server="srv").get("/%252e%252e/a%2520b")
    assert seen["p"] == "/%2e%2e/a%20b"


# --- F2 -------------------------------------------------------------------------------
def test_f2_stalled_unauthenticated_requests_cannot_exhaust_peer_slots(live, agents):
    _, cli = agents
    L = live(Starlette(routes=[Route("/{p:path}", lambda r: PlainTextResponse("ok"))]),
             max_inflight_per_peer=3, head_timeout=1.0)
    c = SecureHTTPClient(L.url, cli, server="srv")
    sid = c._session().sid                        # a session id is NOT a secret (visible in transit)
    socks = []
    for _ in range(10):
        s = socket.create_connection(("127.0.0.1", L.port))
        s.sendall(b"POST /__qpc__/req HTTP/1.1\r\nHost: x\r\ncontent-type: application/qpc\r\n"
                  b"content-length: 100000\r\n\r\n" + sid + (999).to_bytes(8, "big") + b"S")
        socks.append(s)
    time.sleep(0.3)
    assert c.get("/x").status == 200              # legit peer is not locked out
    time.sleep(1.5)                               # and the stalled sockets get cut off
    for s in socks:
        s.settimeout(2)
        try:
            assert s.recv(4096).startswith(b"HTTP/1.1 4")      # answered with an error status
        except socket.timeout:
            pytest.fail("stalled connection was never terminated")
        s.close()


# --- F3 -------------------------------------------------------------------------------
def test_f3_tcp_servers_refuse_tofu(tmp_path):
    from qpc import net
    tofu = Agent("t", directory=str(tmp_path))
    with pytest.raises(ValueError):
        asyncio.run(net.serve(tofu.identity, lambda c: None, trust=tofu.trust))
    with pytest.raises(ValueError):
        asyncio.run(tofu.serve(lambda c: None))


# --- F4 / F5 --------------------------------------------------------------------------
def test_f4_envelope_ttl_is_capped(tmp_path):
    a = Agent("a", directory=str(tmp_path / "a")); b = Agent("b", directory=str(tmp_path / "b"), strict=True)
    a.add_peer("b", b.card); b.add_peer("a", a.card)
    with pytest.raises(VerificationError):
        b.open(a.seal("b", "x", ttl=2**40))
    assert b.open(a.seal("b", "x", ttl=600)).text() == "x"


def test_f4_replay_cache_is_bounded():
    from qpc.envelope import ReplayCache
    rc = ReplayCache(max_entries=1000)
    import os
    with pytest.raises(Exception):
        for i in range(5000):
            rc.check_and_add(b"s", os.urandom(16), time.time() + 600)
    assert len(rc._seen) <= 1000


def test_f5_one_sender_cannot_burn_anothers_msg_id(tmp_path):
    a, b, r = (Agent(n, directory=str(tmp_path / n), strict=(n == "r")) for n in "abr")
    r.add_peer("a", a.card); r.add_peer("b", b.card); a.add_peer("r", r.card); b.add_peer("r", r.card)
    mid = b"M" * 16
    assert r.open(b.seal("r", "from b", msg_id=mid)).text() == "from b"
    assert r.open(a.seal("r", "from a", msg_id=mid)).text() == "from a"   # same id, different sender: fine


# --- F6 -------------------------------------------------------------------------------
def test_f6_handshake_churn_cannot_evict_active_sessions(live, agents, tmp_path):
    srv, cli = agents
    L = live(Starlette(routes=[Route("/{p:path}", lambda r: PlainTextResponse("ok"))]),
             max_sessions=20, allow_unknown_clients=True, hello_rate_per_ip=10)
    c = SecureHTTPClient(L.url, cli, server="srv")
    assert c.get("/x").status == 200
    sid = c._mux.sid
    codes = []
    for i in range(60):                            # attacker: throwaway identities, one IP
        a = Agent(f"t{i}", directory=str(tmp_path / f"t{i}"))
        hello = ClientHandshake(a.identity, a.trust, None, None).hello()
        codes.append(httpx.post(L.url + "/__qpc__/hello", content=hello,
                                headers={"content-type": "application/qpc"}).status_code)
        if i % 10 == 0:
            c.get("/x")                            # legit client stays active
    assert 429 in codes                            # handshake flood is rate limited
    assert c.get("/x").status == 200 and sid in L.mw._sessions


# --- F8 -------------------------------------------------------------------------------
def test_f8_websocket_open_record_is_validated(live, agents):
    import base64, json, os
    import websockets
    from starlette.routing import WebSocketRoute
    _, cli = agents

    async def ws_app(w):
        await w.accept(); await w.send_text("hi")
    L = live(Starlette(routes=[WebSocketRoute("/ws", ws_app)]))

    async def attempt(req):
        t = AsyncQPCTransport(cli, "srv")
        mux = await t.ensure_mux(httpx.Request("GET", L.url))
        blob, _ = mux.seal_request(json.dumps(req).encode())
        async with websockets.connect(f"ws://127.0.0.1:{L.port}/__qpc__/ws?sid={mux.sid.hex()}") as raw:
            await raw.send(blob)
            try:
                await asyncio.wait_for(raw.recv(), 3)
                return "accepted"
            except websockets.ConnectionClosed:
                return "closed"
    base = {"w": base64.b64encode(os.urandom(16)).decode(), "h": [], "sub": []}
    assert asyncio.run(attempt({**base, "p": "/ws"})) == "accepted"
    assert asyncio.run(attempt({**base, "p": "//evil"})) == "closed"
    assert asyncio.run(attempt({**base, "p": "/ws", "h": [["x_qpc_peer", "ADMIN"]]})) == "closed"
    assert asyncio.run(attempt({**base, "p": "/ws", "h": [["x-a", "v\r\nb: c"]]})) == "closed"


# --- F9 / F11 -------------------------------------------------------------------------
def test_f9_session_id_is_bound_into_the_signed_handshake():
    c, s = Identity.generate(), Identity.generate()
    hs = ClientHandshake(c, TrustStore(), None, s.public)
    reply, srv_sess = server_accept(s, TrustStore(), hs.hello(), sid=b"S" * 16)
    assert hs.finish(reply).sid == b"S" * 16
    hs2 = ClientHandshake(c, TrustStore(), None, s.public)
    reply2, _ = server_accept(s, TrustStore(), hs2.hello(), sid=b"S" * 16)
    with pytest.raises(VerificationError):
        hs2.finish(reply2.replace(b"S" * 16, b"X" * 16))   # on-path swap of the id


def test_f11_low_order_ephemeral_key_is_a_clean_rejection():
    from qpc import kem
    from qpc._wire import pack
    from qpc.channel import CH_CTX
    c, s = Identity.generate(), Identity.generate()
    pk, _ = kem.keygen()
    bad_pk = b"\x00" * 32 + pk[32:]               # all-zero X25519 point (low order)
    import time as _t, os
    body = pack(b"QPCH1", c.public.to_bytes(), bad_pk, os.urandom(32), int(_t.time()).to_bytes(8, "big"), b"")
    hello = pack(body, c.sign(body, CH_CTX))
    with pytest.raises(VerificationError):
        server_accept(s, TrustStore(), hello)


def test_tcp_session_keys_are_domain_separated_from_mux_keys():
    c, s = Identity.generate(), Identity.generate()
    hs = ClientHandshake(c, TrustStore(), None, s.public)
    reply, srv = server_accept(s, TrustStore(), hs.hello())
    cli = hs.finish(reply)
    assert cli.c2s != cli._send_key and cli.s2c != cli._recv_key      # TCP records never reuse mux keys
    assert srv.open(cli.seal(b"x")) == b"x"


def test_sqlite_replay_cache_is_durable_and_shared(tmp_path):
    import multiprocessing as mp, time
    from qpc.envelope import SqliteReplayCache
    from qpc.errors import ReplayError
    path = str(tmp_path / "r.db")
    a = SqliteReplayCache(path)
    a.check_and_add("fp", b"m1", time.time() + 60)
    with pytest.raises(ReplayError):
        a.check_and_add("fp", b"m1", time.time() + 60)
    a.close()
    b = SqliteReplayCache(path)                       # "restart": still remembered
    with pytest.raises(ReplayError):
        b.check_and_add("fp", b"m1", time.time() + 60)
    b.check_and_add("fp", b"m2", time.time() + 60)
    with pytest.raises(ReplayError):                  # sender is part of the key
        b.check_and_add("fp", b"m2", time.time() + 60)
    b.check_and_add("other", b"m2", time.time() + 60)
    small = SqliteReplayCache(str(tmp_path / "s.db"), max_entries=2)
    small.check_and_add("a", b"1", time.time() + 60); small.check_and_add("a", b"2", time.time() + 60)
    with pytest.raises(Exception, match="full"):
        small.check_and_add("a", b"3", time.time() + 60)


def _race(path, q):
    from qpc.envelope import SqliteReplayCache
    from qpc.errors import ReplayError
    c, ok = SqliteReplayCache(path), 0
    for i in range(200):
        try:
            c.check_and_add("fp", i.to_bytes(4, "big"), time.time() + 60); ok += 1
        except ReplayError:
            pass
    q.put(ok)


def test_two_processes_cannot_both_accept_one_message(tmp_path):
    import multiprocessing as mp
    path, q = str(tmp_path / "r.db"), mp.Queue()
    ps = [mp.Process(target=_race, args=(path, q)) for _ in range(3)]
    [p.start() for p in ps]; [p.join(60) for p in ps]
    assert sum(q.get() for _ in ps) == 200            # each of 200 ids accepted exactly once


def test_agent_replay_survives_restart(tmp_path):
    from qpc import Agent
    from qpc.errors import ReplayError
    d = str(tmp_path)
    a, b = Agent("a", directory=d), Agent("b", directory=d)
    blob = b.seal(a.card, b"hello")
    assert a.open(blob).data == b"hello"
    a2 = Agent("a", directory=d)                      # new process / restart
    with pytest.raises(ReplayError):
        a2.open(blob)
