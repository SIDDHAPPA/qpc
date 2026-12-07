import asyncio
import hashlib
import json

import httpx
import pytest

from qpc import VerificationError
from qpc import mux as M
from qpc.channel import ClientHandshake, HelloReplayCache, server_accept
from qpc.http import (AsyncQPCTransport, QPCTransport, SecureHTTPClient,
                      _upload_frames, trailers)
from qpc import Identity, TrustStore


async def sink(scope, receive, send):
    """ASGI app: hashes the request body as it streams in; sends trailers when asked."""
    if scope["type"] != "http":
        return
    h, n = hashlib.sha256(), 0
    while True:
        m = await receive()
        if m["type"] == "http.disconnect":
            return
        h.update(m.get("body", b"")); n += len(m.get("body", b""))
        if not m.get("more_body"):
            break
    body = json.dumps({"sha": h.hexdigest(), "n": n}).encode()
    if scope["path"] == "/trail":
        await send({"type": "http.response.start", "status": 200, "headers": [], "trailers": True})
        await send({"type": "http.response.body", "body": body, "more_body": False})
        await send({"type": "http.response.trailers", "headers": [(b"x-digest", b"abc")]})
    else:
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": body})


def blob(n):
    return (b"0123456789abcdef" * 4096)[: 65536] * (n // 65536) 


def test_large_streamed_upload_all_clients(live, agents):
    _, cli = agents
    L = live(sink, max_body=64 * 1024)  # tiny single-record cap: uploads must not be buffered by it
    big = blob(24 * 1024 * 1024)
    want = {"sha": hashlib.sha256(big).hexdigest(), "n": len(big)}

    def chunks():
        for i in range(0, len(big), 1 << 20):
            yield big[i:i + (1 << 20)]

    with httpx.Client(transport=QPCTransport(cli, "srv"), timeout=60) as c:  # sync, generator body
        assert c.post(L.url + "/up", content=chunks()).json() == want
        assert c.post(L.url + "/up", content=big).json() == want  # big buffered body -> framed too

    async def go():
        async def agen():
            for ch in chunks():
                yield ch
        async with httpx.AsyncClient(transport=AsyncQPCTransport(cli, "srv"), timeout=60) as c:
            a = (await c.post(L.url + "/up", content=agen())).json()
            b = (await c.post(L.url + "/up", content=big)).json()
            return a, b
    assert asyncio.run(go()) == (want, want)

    r = SecureHTTPClient(L.url, cli, server="srv").request("POST", "/up", body_iter=chunks())
    assert r.json() == want


def test_small_body_still_single_record(live, agents):
    _, cli = agents
    L = live(sink)
    with httpx.Client(transport=QPCTransport(cli, "srv")) as c:
        assert c.post(L.url + "/up", content=b"hi").json()["n"] == 2


def test_upload_cap_enforced(live, agents):
    _, cli = agents
    L = live(sink, max_upload=1 << 20)
    with httpx.Client(transport=QPCTransport(cli, "srv"), timeout=30) as c:
        with pytest.raises(Exception):  # stream is cut with no final frame
            c.post(L.url + "/up", content=iter([b"x" * (1 << 19)] * 8))


def test_truncated_upload_is_never_answered_as_success(live, agents):
    _, cli = agents
    L = live(sink)
    c = SecureHTTPClient(L.url, cli, server="srv")
    mux = c._session()
    ctr = mux.next_ctr()
    frames = list(_upload_frames(mux, ctr, "POST", "/up", [], [b"a" * 1000, b"b" * 1000]))
    cut = b"".join(frames[:-1])  # attacker drops the final frame
    status, chunks = c.io.post_stream(L.url + "/__qpc__/req", cut)
    reader = mux.reader(ctr)
    with pytest.raises(VerificationError):
        from qpc.http import _records
        list(_records(chunks, reader)) if status == 200 else (_ for _ in ()).throw(VerificationError("rejected"))


def test_tampered_upload_rejected(live, agents):
    _, cli = agents
    L = live(sink)
    c = SecureHTTPClient(L.url, cli, server="srv")
    mux = c._session()
    ctr = mux.next_ctr()
    data = bytearray(b"".join(_upload_frames(mux, ctr, "POST", "/up", [], [b"a" * 100])))
    data[40] ^= 1
    status, _ = c.io.post_stream(L.url + "/__qpc__/req", bytes(data))
    assert status == 403


def test_replayed_upload_rejected(live, agents):
    _, cli = agents
    L = live(sink)
    c = SecureHTTPClient(L.url, cli, server="srv")
    mux = c._session()
    ctr = mux.next_ctr()
    data = b"".join(_upload_frames(mux, ctr, "POST", "/up", [], [b"a" * 100]))
    assert c.io.post_stream(L.url + "/__qpc__/req", data)[0] == 200
    assert c.io.post_stream(L.url + "/__qpc__/req", data)[0] == 403


def test_trailers(live, agents):
    _, cli = agents
    L = live(sink)
    r = SecureHTTPClient(L.url, cli, server="srv").stream("POST", "/trail", body=b"x")
    r.read()
    assert r.trailers == [["x-digest", "abc"]]
    with httpx.Client(transport=QPCTransport(cli, "srv")) as c:
        resp = c.post(L.url + "/trail", content=b"x")
        assert trailers(resp) == [["x-digest", "abc"]]


def test_client_hello_replay_rejected():
    c, s = Identity.generate(), Identity.generate()
    cache = HelloReplayCache()
    hello = ClientHandshake(c, TrustStore(), None, s.public).hello()
    server_accept(s, TrustStore(), hello, replay=cache)
    with pytest.raises(VerificationError):
        server_accept(s, TrustStore(), hello, replay=cache)
