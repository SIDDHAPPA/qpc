"""Client side of the HTTP middleware.

* SecureHTTPClient: stdlib-only, `client.get("/x")`, `client.post("/y", json=...)`
* QPCTransport / AsyncQPCTransport: drop-in `transport=` for httpx, which
  makes httpx-based SDKs (MCP, OpenAI, Anthropic, ...) speak QPC unchanged.
"""
from __future__ import annotations

import asyncio
import base64
import threading
import json
import os
import urllib.request
from dataclasses import dataclass, field

from .agent import Agent
from . import mux as _mux
from ._wire import unpack
from .asgi import HELLO_PATH, HOP, QPC_TYPE, REQ_PATH, WELL_KNOWN
from .channel import ClientHandshake
from .errors import QPCError, RevokedPeer, UntrustedPeer, VerificationError
from .identity import PublicIdentity

ENDPOINT = "/__qpc__"


@dataclass
class Response:
    status: int
    headers: list = field(default_factory=list)
    body: bytes = b""

    def json(self):
        return json.loads(self.body)

    @property
    def text(self) -> str:
        return self.body.decode()


class _Core:
    """Seals requests and opens responses; does no I/O itself."""

    def __init__(self, agent: Agent, server: PublicIdentity):
        self.agent, self.server = agent, server

    def prepare(self, method: str, target: str, headers, body: bytes):
        req_id = os.urandom(16)
        inner = json.dumps({
            "m": method, "p": target, "b": base64.b64encode(body).decode(),
            "h": [[k, v] for k, v in headers if k.lower() not in HOP]}).encode()
        return self.agent.seal(self.server, inner, 60, msg_id=req_id), req_id

    def finish(self, status: int, blob: bytes, req_id: bytes) -> Response:
        if status != 200:
            raise VerificationError(f"server refused the secure request (HTTP {status})")
        msg = self.agent.open(blob)
        if msg.sender.fingerprint != self.server.fingerprint:
            raise UntrustedPeer("response signed by an unexpected identity")
        if msg.aad != req_id:
            raise VerificationError("response is not bound to this request")
        d = json.loads(msg.data)
        return Response(d["s"], d["h"], base64.b64decode(d["b"]))


class _Urllib:
    def get(self, url):
        with urllib.request.urlopen(url, timeout=15) as r:
            return r.read()

    def post(self, url, body):
        req = urllib.request.Request(url, body, {"Content-Type": QPC_TYPE.decode()})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()


    def post_stream(self, url, body):
        hdrs = {"Content-Type": QPC_TYPE.decode()}
        if not isinstance(body, (bytes, bytearray)):
            hdrs["Transfer-Encoding"] = "chunked"  # streamed upload
        req = urllib.request.Request(url, body, hdrs)
        try:
            r = urllib.request.urlopen(req, timeout=60)
        except urllib.error.HTTPError as e:
            return e.code, iter([e.read()])

        def chunks():
            with r:
                while True:
                    c = r.read1(65536)
                    if not c:
                        return
                    yield c
        return r.status, chunks()


def _records(chunks, reader):
    """Decrypt a stream of ciphertext chunks into plaintext frames; detects truncation."""
    for c in chunks:
        for final, data in reader.feed(c):
            if not final:
                yield data
    reader.check_complete()


class _Hello:
    """I/O-free helper for the one-time session handshake."""

    def __init__(self, agent: Agent, server: PublicIdentity, name: str):
        self.agent, self.server, self.name = agent, server, name

    def start(self):
        hs = ClientHandshake(self.agent.identity, self.agent.trust, self.name, self.server)
        return hs, hs.hello()

    @staticmethod
    def finish(hs, body: bytes) -> _mux.ClientMux:
        s = hs.finish(body)  # the session id is inside the signed server hello
        if len(s.sid) != _mux.SID_LEN:
            raise VerificationError("server did not provide a session id")
        return _mux.ClientMux(s.sid, s.c2s, s.s2c, s.master, s.peer)


def _mux_request(mux: _mux.ClientMux, method: str, target: str, headers, body: bytes):
    plain = json.dumps({"m": method, "p": target, "b": base64.b64encode(body).decode(),
                        "h": [[k, v] for k, v in headers if k.lower() not in HOP]}).encode()
    return mux.seal_request(plain)


FRAME_CHUNK = 1 << 20
UPLOAD_THRESHOLD = 256 * 1024  # bigger bodies are sent as a stream of frames


def _upload_head(method: str, target: str, headers) -> bytes:
    return json.dumps({"m": method, "p": target,
                       "h": [[k, v] for k, v in headers if k.lower() not in HOP]}).encode()


def _upload_frames(mux: _mux.ClientMux, ctr: int, method, target, headers, chunks):
    """Sync generator: wire bytes of a streamed (mode S) request."""
    w = mux.upload_writer(ctr)
    yield mux.sid + ctr.to_bytes(8, "big") + b"S"
    yield w.frame(_upload_head(method, target, headers))
    for c in chunks:
        for i in range(0, len(c), FRAME_CHUNK):
            yield w.frame(bytes(c[i:i + FRAME_CHUNK]))
    yield w.frame(b"", final=True)


async def _aupload_frames(mux: _mux.ClientMux, ctr: int, method, target, headers, chunks):
    w = mux.upload_writer(ctr)
    yield mux.sid + ctr.to_bytes(8, "big") + b"S"
    yield w.frame(_upload_head(method, target, headers))
    async for c in chunks:
        for i in range(0, len(c), FRAME_CHUNK):
            yield w.frame(bytes(c[i:i + FRAME_CHUNK]))
    yield w.frame(b"", final=True)


@dataclass
class StreamResponse:
    status: int
    headers: list
    chunks: object  # iterator of plaintext body chunks
    reader: object = None

    def read(self) -> Response:
        return Response(self.status, self.headers, b"".join(self.chunks))

    @property
    def trailers(self) -> list | None:
        """HTTP trailers, available once the body has been fully consumed."""
        return self.reader.trailers if self.reader else None


class SecureHTTPClient:
    def __init__(self, base_url: str, agent: Agent, server: str | None = None, io=None,
                 stateless: bool = False):
        """`server`: peer name or card to pin. If omitted, the server's identity is
        fetched from /.well-known/qpc and checked by the agent's trust policy
        (TOFU pins on first contact: use `server=` for real security)."""
        self.base, self.agent, self.io = base_url.rstrip("/"), agent, io or _Urllib()
        self._core: _Core | None = None
        self._server = server
        self.stateless, self._mux, self._lock = stateless, None, threading.Lock()

    def _ensure(self) -> _Core:
        if not self._core:
            if self._server:
                pub = self.agent._resolve(self._server)
            else:
                pub = PublicIdentity.from_card(self.io.get(self.base + WELL_KNOWN).decode())
            self.agent.trust.check(pub, self.base)
            self._core = _Core(self.agent, pub)
        return self._core

    def _session(self) -> _mux.ClientMux:
        with self._lock:
            if self._mux is not None and self.agent.trust.is_revoked(self._mux.peer):
                self._mux = None  # server key was revoked/rotated out: drop the session
            if self._mux is None or self._mux.stale():
                hello = _Hello(self.agent, self._ensure().server, self.base)
                hs, blob = hello.start()
                status, out = self.io.post(self.base + HELLO_PATH, blob)
                if status != 200:
                    raise VerificationError(f"server refused the handshake (HTTP {status})")
                self._mux = hello.finish(hs, out)
            return self._mux

    def stream(self, method: str, path: str, *, json_body=None, body: bytes = b"",
               headers=(), body_iter=None) -> StreamResponse:
        """Open a response whose body is decrypted incrementally (SSE etc.).
        `body_iter` (an iterable of bytes) streams a large upload without buffering it."""
        headers = list(headers)
        if json_body is not None:
            body = json.dumps(json_body).encode()
            headers.append(("content-type", "application/json"))
        big = body_iter is not None or len(body) > UPLOAD_THRESHOLD
        for attempt in (0, 1):
            mux = self._session()
            if big:
                ctr = mux.next_ctr()
                payload = _upload_frames(mux, ctr, method, path, headers,
                                         body_iter if body_iter is not None else [body])
            else:
                payload, ctr = _mux_request(mux, method, path, headers, body)
            status, chunks = self.io.post_stream(self.base + REQ_PATH, payload)
            if status == 401 and attempt == 0 and body_iter is None:  # server forgot us
                with self._lock:
                    self._mux = None
                continue
            break
        if status != 200:
            raise VerificationError(f"server refused the secure request (HTTP {status})")
        reader = mux.reader(ctr)
        records = _records(chunks, reader)
        head = json.loads(next(records))
        return StreamResponse(head["s"], head["h"], records, reader)

    def request(self, method: str, path: str, *, json_body=None, body: bytes = b"",
                headers=(), body_iter=None) -> Response:
        if not self.stateless:
            return self.stream(method, path, json_body=json_body, body=body, headers=headers,
                               body_iter=body_iter).read()
        headers = list(headers)
        if json_body is not None:
            body = json.dumps(json_body).encode()
            headers.append(("content-type", "application/json"))
        core = self._ensure()
        blob, rid = core.prepare(method, path, headers, body)
        status, out = self.io.post(self.base + ENDPOINT, blob)
        return core.finish(status, out, rid)

    def get(self, path, **kw): return self.request("GET", path, **kw)
    def post(self, path, **kw): return self.request("POST", path, **kw)


# ---- httpx integration (optional dependency) -------------------------------
def _target(url) -> str:
    return url.raw_path.decode()


try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None

if httpx:
    def _wrap(request, path: str, blob: bytes):
        return httpx.Request("POST", request.url.copy_with(raw_path=path.encode(), query=None),
                             content=blob, headers={"content-type": QPC_TYPE.decode()})

    class _SyncStream(httpx.SyncByteStream):
        def __init__(self, records, resp):
            self._r, self._resp = records, resp

        def __iter__(self):
            yield from self._r

        def close(self):
            self._resp.close()

    class _AsyncStream(httpx.AsyncByteStream):
        def __init__(self, records, resp):
            self._r, self._resp = records, resp

        async def __aiter__(self):
            async for c in self._r:
                yield c

        async def aclose(self):
            await self._resp.aclose()

    async def _arecords(resp, reader):
        async for c in resp.stream:
            for final, data in reader.feed(c):
                if not final:
                    yield data
        reader.check_complete()

    class QPCTransport(httpx.BaseTransport):
        """Sync httpx transport: one handshake, then cheap AES-GCM per request, streaming bodies."""

        def __init__(self, agent: Agent, server: str | PublicIdentity,
                     inner: httpx.BaseTransport | None = None, stateless: bool = False):
            self.agent, self.stateless = agent, stateless
            self._server = agent._resolve(server)
            self._core = _Core(agent, self._server)
            self._inner = inner or httpx.HTTPTransport()
            self._mux, self._lock = None, threading.Lock()

        def _session(self, request) -> _mux.ClientMux:
            with self._lock:
                if self.agent.trust.is_revoked(self._server):
                    raise RevokedPeer("server identity was revoked or rotated out")
                if self._mux is None or self._mux.stale():
                    hello = _Hello(self.agent, self._server, str(request.url.copy_with(raw_path=b"/")))
                    hs, blob = hello.start()
                    r = self._inner.handle_request(_wrap(request, HELLO_PATH, blob))
                    r.read()
                    if r.status_code != 200:
                        raise VerificationError(f"server refused the handshake (HTTP {r.status_code})")
                    self._mux = hello.finish(hs, r.content)
                return self._mux

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            streamed = not isinstance(request.stream, httpx.ByteStream)
            body = b"" if streamed else request.read()
            if self.stateless:
                body = request.read()
                blob, rid = self._core.prepare(request.method, _target(request.url),
                                               request.headers.multi_items(), body)
                r = self._inner.handle_request(_wrap(request, ENDPOINT, blob))
                r.read()
                res = self._core.finish(r.status_code, r.content, rid)
                return httpx.Response(res.status, headers=res.headers, content=res.body)
            big = streamed or len(body) > UPLOAD_THRESHOLD
            for attempt in (0, 1):
                mux = self._session(request)
                if big:
                    ctr = mux.next_ctr()
                    blob = _upload_frames(mux, ctr, request.method, _target(request.url),
                                          request.headers.multi_items(),
                                          request.stream if streamed else [body])
                else:
                    blob, ctr = _mux_request(mux, request.method, _target(request.url),
                                             request.headers.multi_items(), body)
                r = self._inner.handle_request(_wrap(request, REQ_PATH, blob))
                if r.status_code == 401 and attempt == 0 and not streamed:
                    r.read(); r.close()
                    with self._lock:
                        self._mux = None
                    continue
                break
            if r.status_code != 200:
                r.read(); r.close()
                raise VerificationError(f"server refused the secure request (HTTP {r.status_code})")
            reader = mux.reader(ctr)
            records = _records(r.stream, reader)
            head = json.loads(next(records))
            return httpx.Response(head["s"], headers=head["h"], stream=_SyncStream(records, r),
                                  extensions={"qpc_reader": reader})

    class AsyncQPCTransport(httpx.AsyncBaseTransport):
        """Async httpx transport with the same properties, plus WebSocket sessions (see qpc.ws)."""

        def __init__(self, agent: Agent, server: str | PublicIdentity,
                     inner: httpx.AsyncBaseTransport | None = None, stateless: bool = False):
            self.agent, self.stateless = agent, stateless
            self._server = agent._resolve(server)
            self._core = _Core(agent, self._server)
            self._inner = inner or httpx.AsyncHTTPTransport()
            self._mux, self._lock = None, asyncio.Lock()

        async def ensure_mux(self, request) -> _mux.ClientMux:
            async with self._lock:
                if self.agent.trust.is_revoked(self._server):
                    raise RevokedPeer("server identity was revoked or rotated out")
                if self._mux is None or self._mux.stale():
                    hello = _Hello(self.agent, self._server, str(request.url.copy_with(raw_path=b"/")))
                    hs, blob = await asyncio.to_thread(hello.start)
                    r = await self._inner.handle_async_request(_wrap(request, HELLO_PATH, blob))
                    await r.aread()
                    if r.status_code != 200:
                        raise VerificationError(f"server refused the handshake (HTTP {r.status_code})")
                    self._mux = await asyncio.to_thread(hello.finish, hs, r.content)
                return self._mux

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            streamed = not isinstance(request.stream, httpx.ByteStream)
            body = b"" if streamed else await request.aread()
            if self.stateless:
                body = await request.aread()
                blob, rid = await asyncio.to_thread(
                    self._core.prepare, request.method, _target(request.url),
                    request.headers.multi_items(), body)
                r = await self._inner.handle_async_request(_wrap(request, ENDPOINT, blob))
                await r.aread()
                res = await asyncio.to_thread(self._core.finish, r.status_code, r.content, rid)
                return httpx.Response(res.status, headers=res.headers, content=res.body)
            big = streamed or len(body) > UPLOAD_THRESHOLD
            for attempt in (0, 1):
                mux = await self.ensure_mux(request)
                if big:
                    ctr = mux.next_ctr()
                    src = request.stream
                    if not streamed:
                        async def _one():
                            yield body
                        src = _one()
                    elif not hasattr(src, "__aiter__"):  # sync iterator body on an async client
                        raise QPCError("use an async iterable as the request body")
                    blob = _aupload_frames(mux, ctr, request.method, _target(request.url),
                                           request.headers.multi_items(), src)
                else:
                    blob, ctr = _mux_request(mux, request.method, _target(request.url),
                                             request.headers.multi_items(), body)
                r = await self._inner.handle_async_request(_wrap(request, REQ_PATH, blob))
                if r.status_code == 401 and attempt == 0 and not streamed:
                    await r.aread(); await r.aclose()
                    async with self._lock:
                        self._mux = None
                    continue
                break
            if r.status_code != 200:
                await r.aread(); await r.aclose()
                raise VerificationError(f"server refused the secure request (HTTP {r.status_code})")
            reader = mux.reader(ctr)
            records = _arecords(r, reader)
            head = json.loads(await records.__anext__())
            return httpx.Response(head["s"], headers=head["h"], stream=_AsyncStream(records, r),
                                  extensions={"qpc_reader": reader})


def trailers(response) -> list | None:
    """HTTP trailers of an httpx response made through a QPC transport (after reading the body)."""
    rd = response.extensions.get("qpc_reader")
    return rd.trailers if rd else None
