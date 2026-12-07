import asyncio
import time

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route, WebSocketRoute

from qpc import VerificationError
from qpc import mux as M
from qpc import ws as qws
from qpc.http import AsyncQPCTransport, QPCTransport, SecureHTTPClient


async def sse(request):
    async def gen():
        for i in range(3):
            yield f"data: {i}\n\n".encode()
            await asyncio.sleep(0.4)
    return StreamingResponse(gen(), media_type="text/event-stream")

async def ping(request):
    return JSONResponse({"n": request.query_params.get("n"), "peer": request.headers["x-qpc-peer"]})

async def echo_ws(ws):
    await ws.accept()
    assert ws.headers["x-qpc-peer"]
    while True:
        try:
            m = await ws.receive()
        except Exception:
            return
        if m["type"] == "websocket.disconnect":
            return
        if m.get("text") is not None:
            await ws.send_text("echo:" + m["text"])
        else:
            await ws.send_bytes(m["bytes"][::-1])

APP = Starlette(routes=[Route("/sse", sse), Route("/ping", ping), WebSocketRoute("/ws", echo_ws)])


def test_sse_streams_incrementally_async(live, agents):
    srv, cli = agents
    L = live(APP)

    async def go():
        t = AsyncQPCTransport(cli, "srv")
        async with httpx.AsyncClient(transport=t) as c:
            t0, arrivals = time.time(), []
            async with c.stream("GET", L.url + "/sse") as r:
                async for chunk in r.aiter_bytes():
                    arrivals.append((time.time() - t0, chunk))
            return arrivals
    arr = asyncio.run(go())
    data = b"".join(c for _, c in arr)
    assert data == b"data: 0\n\ndata: 1\n\ndata: 2\n\n"
    assert arr[0][0] < 0.5 < arr[-1][0]  # first event arrived long before the last


def test_sync_transport_streams(live, agents):
    _, cli = agents
    L = live(APP)
    with httpx.Client(transport=QPCTransport(cli, "srv")) as c:
        t0 = time.time()
        with c.stream("GET", L.url + "/sse") as r:
            it = r.iter_lines()
            first = next(it)
            assert first == "data: 0" and time.time() - t0 < 0.6
            rest = [x for x in it if x]
        assert rest == ["data: 1", "data: 2"]
        assert c.get(L.url + "/ping?n=7").json()["n"] == "7"


def test_urllib_client_streams(live, agents):
    _, cli = agents
    L = live(APP)
    c = SecureHTTPClient(L.url, cli, server="srv")
    r = c.stream("GET", "/sse")
    t0 = time.time()
    first = next(iter(r.chunks))
    assert first == b"data: 0\n\n" and time.time() - t0 < 0.6
    assert b"".join(r.chunks) == b"data: 1\n\ndata: 2\n\n"


def test_one_handshake_many_concurrent_requests(live, agents):
    srv, cli = agents
    L = live(APP)

    async def go():
        t = AsyncQPCTransport(cli, "srv")
        async with httpx.AsyncClient(transport=t) as c:
            rs = await asyncio.gather(*[c.get(L.url + f"/ping?n={i}") for i in range(40)])
            return [r.json()["n"] for r in rs]
    assert asyncio.run(go()) == [str(i) for i in range(40)]
    assert len(L.mw._sessions) == 1


def test_session_loss_recovers(live, agents):
    _, cli = agents
    L = live(APP)
    c = SecureHTTPClient(L.url, cli, server="srv")
    assert c.get("/ping?n=1").status == 200
    L.mw._sessions.clear()  # simulate server restart
    assert c.get("/ping?n=2").json()["n"] == "2"


def test_websocket_roundtrip_and_isolation(live, agents):
    _, cli = agents
    L = live(APP)

    async def go():
        t = AsyncQPCTransport(cli, "srv")
        a = await qws.connect(t, L.url.replace("http", "ws") + "/ws")
        b = await qws.connect(t, L.url.replace("http", "ws") + "/ws")
        await a.send("hi"); await b.send(b"abc")
        out = (await a.recv(), await b.recv())
        await a.close(); await b.close()
        return out
    assert asyncio.run(go()) == ("echo:hi", b"cba")


def test_plain_websocket_and_plain_http_refused(live, agents):
    import websockets
    L = live(APP)
    assert httpx.get(L.url + "/ping").status_code == 426

    async def go():
        try:
            async with websockets.connect(L.url.replace("http", "ws") + "/ws"):
                return "connected"
        except websockets.InvalidStatus as e:
            return e.response.status_code
    assert asyncio.run(go()) == 403


def test_unknown_client_cannot_handshake(live, agents, tmp_path):
    from qpc import Agent
    srv, _ = agents
    L = live(APP)
    x = Agent("x", directory=str(tmp_path / "x")); x.add_peer("srv", srv.card)
    with pytest.raises(VerificationError, match="403"):
        SecureHTTPClient(L.url, x, server="srv").get("/ping")


def test_stream_truncation_and_tamper_detected():
    key, sid = b"k" * 32, b"s" * 16
    w = M.FrameWriter(key, sid, 5)
    frames = w.frame(b"head") + w.frame(b"body") + w.frame(b"", final=True)
    r = M.FrameReader(key, sid, 5)
    assert [d for _, d in r.feed(frames)] == [b"head", b"body", b""]
    r.check_complete()
    r = M.FrameReader(key, sid, 5)
    r.feed(w_cut := frames[: len(frames) - 20])  # lose the final frame
    with pytest.raises(VerificationError):
        r.check_complete()
    bad = bytearray(frames); bad[10] ^= 1
    with pytest.raises(VerificationError):
        M.FrameReader(key, sid, 5).feed(bytes(bad))
    with pytest.raises(VerificationError):  # frames moved to another request
        M.FrameReader(key, sid, 6).feed(frames)


def test_replay_window_out_of_order():
    sid = M.new_sid()
    c = M.ClientMux(sid, b"a" * 32, b"b" * 32, b"m" * 32, None)
    s = M.ServerMux(sid, b"a" * 32, b"b" * 32, b"m" * 32, None)
    blobs = [c.seal_request(b"x%d" % i)[0] for i in range(5)]
    for i in (3, 1, 4, 0, 2):  # any order accepted once
        assert s.open_request(blobs[i])[1] == b"x%d" % i
    with pytest.raises(Exception):
        s.open_request(blobs[2])  # replay
    forged = bytearray(c.seal_request(b"y")[0]); forged[-1] ^= 1
    with pytest.raises(VerificationError):
        s.open_request(bytes(forged))
