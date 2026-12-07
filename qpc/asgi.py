"""ASGI middleware: put ANY ASGI app (FastAPI, Starlette, MCP servers over
HTTP, ...) behind QPC with one line.

    app = QPCMiddleware(app, Agent("server", strict=True))

Clients POST sealed envelopes (Content-Type: application/qpc). The middleware
opens them, replays the inner HTTP request into your app, and returns the
response sealed to the caller and bound to that request. Anything else is
refused (require=True) so nothing is accidentally served in the clear.
Streaming responses (SSE) are buffered, not streamed."""
from __future__ import annotations

import asyncio
import base64
import json
from urllib.parse import unquote

import collections
import re
import time

from . import mux as _mux
from ._wire import pack
from . import envelope
from .agent import Agent, Message
from .trust import TrustStore
from .channel import HelloReplayCache, server_accept
from .errors import QPCError, VerificationError

QPC_TYPE = b"application/qpc"
WELL_KNOWN = "/.well-known/qpc"
HELLO_PATH, REQ_PATH, WS_PATH = "/__qpc__/hello", "/__qpc__/req", "/__qpc__/ws"
STREAM_TYPE = b"application/qpc"
PEER_HEADER = "x-qpc-peer"
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_BADVAL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_PATH = re.compile(r"^/(?!/)[\x21-\x7e]*$")
MAX_HEADERS, MAX_HEADER_BYTES, MAX_TARGET = 100, 32 * 1024, 8192
HOP = {"host", "content-length", "connection", "transfer-encoding", "keep-alive",
       "upgrade", "te", "trailer", PEER_HEADER}


class _RateLimiter:
    """Token bucket per key (rate/s, burst 2x). rate<=0 disables."""

    def __init__(self, rate: float):
        self.rate, self._b = rate, {}

    def allow(self, key="*") -> bool:
        if self.rate <= 0:
            return True
        now = time.monotonic()
        if len(self._b) > 10_000:
            self._b = {k: v for k, v in self._b.items() if now - v[1] < 60}
        tokens, last = self._b.get(key, (max(5.0, 2 * self.rate), now))
        cap = max(5.0, 2 * self.rate)
        tokens = min(cap, tokens + (now - last) * self.rate)
        if tokens < 1:
            self._b[key] = (tokens, now)
            return False
        self._b[key] = (tokens - 1, now)
        return True


class QPCMiddleware:
    def __init__(self, app, agent: Agent, *, require: bool = True,
                 allow_unknown_clients: bool = False, max_body: int = 8 * 1024 * 1024,
                 session_ttl: float = 3600, max_sessions: int = 10_000,
                 max_upload: int = 1 << 30, max_sessions_per_peer: int = 16,
                 max_inflight_per_peer: int = 64, max_ws_message: int = 1 << 20, audit=None,
                 head_timeout: float = 10.0, idle_timeout: float = 120.0,
                 hello_rate_per_ip: float = 20.0, hello_rate_global: float = 200.0):
        if agent.trust.mode != "strict" and not allow_unknown_clients:
            raise ValueError(
                "server agent trusts unknown clients (TOFU). Use Agent(..., strict=True) "
                "and agent.add_peer() for each allowed client, or pass "
                "allow_unknown_clients=True to accept anyone who can reach you.")
        self.app, self.agent, self.require, self.max_body = app, agent, require, max_body
        self.session_ttl, self.max_sessions, self.max_upload = session_ttl, max_sessions, max_upload
        self._hello_replay = HelloReplayCache()
        self.max_sessions_per_peer, self.max_inflight_per_peer = max_sessions_per_peer, max_inflight_per_peer
        self.max_ws_message = max_ws_message
        self._inflight: collections.Counter = collections.Counter()
        self.head_timeout, self.idle_timeout = head_timeout, idle_timeout
        self._hello_ip = _RateLimiter(hello_rate_per_ip)
        self._hello_all = _RateLimiter(hello_rate_global)
        # anonymous servers must not pin (and persist) every stranger's key forever
        self.audit = audit or agent.audit
        if agent.trust.mode == "strict":
            self._trust = agent.trust
        else:  # public server: record nothing about strangers, but keep a persistent blocklist
            bl = agent.trust.path.with_name("blocklist.json") if agent.trust.path else None
            self._trust = TrustStore(bl, "open", self.audit)
        if self.audit and agent.trust.audit is None:
            agent.trust.audit = self.audit
        self._sessions: collections.OrderedDict[bytes, _mux.ServerMux] = collections.OrderedDict()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            if scope["type"] == "websocket" and scope["path"] == WS_PATH:
                return await self._ws(scope, receive, send)
            if self.require:
                if scope["type"] == "websocket":
                    await receive()
                    await send({"type": "websocket.close", "code": 1008})
                return
            return await self.app(_scrub(scope), receive, send)
        headers = {k.lower(): v for k, v in scope["headers"]}
        if scope["method"] == "GET" and scope["path"] == WELL_KNOWN:
            return await _respond(send, 200, b"text/plain", self.agent.card.encode())
        if scope["method"] == "POST" and scope["path"] == HELLO_PATH:
            return await self._hello(scope, receive, send)
        if scope["method"] == "POST" and scope["path"] == REQ_PATH:
            return await self._mux_request(scope, receive, send)
        is_qpc = (scope["method"] == "POST"
                  and headers.get(b"content-type", b"").split(b";")[0].strip() == QPC_TYPE)
        if not is_qpc:
            if self.require:
                return await _respond(send, 426, b"text/plain", b"qpc required")
            return await self.app(_scrub(scope), receive, send)
        await self._handle(scope, receive, send)

    async def _read_body(self, receive, send):
        body = bytearray()
        while True:
            m = await receive()
            if m["type"] != "http.request":
                return None
            body += m.get("body", b"")
            if len(body) > self.max_body:
                await _respond(send, 413, b"text/plain", b"too large")
                return None
            if not m.get("more_body"):
                return bytes(body)

    async def _handle(self, scope, receive, send):
        body = await self._read_body(receive, send)
        if body is None:
            return
        try:  # crypto is CPU-bound: keep the event loop free
            o = await asyncio.to_thread(envelope.open_envelope, self.agent.identity, bytes(body),
                                        self._trust, self.agent._replay)
            msg = Message(o.plaintext, o.sender, o.msg_id, o.aad)
            req = json.loads(msg.data)
            inner = _inner_scope(scope, req, msg.sender.fingerprint)
            payload = base64.b64decode(req.get("b", ""))
        except Exception:
            return await _respond(send, 403, b"text/plain", b"rejected")  # no oracle

        status, rheaders, rbody = await _run(self.app, inner, payload)
        out = json.dumps({"s": status, "h": rheaders,
                          "b": base64.b64encode(rbody).decode()}).encode()
        sealed = await asyncio.to_thread(
            self.agent.seal, msg.sender, out, 60, aad=msg.msg_id)
        await _respond(send, 200, QPC_TYPE, sealed)

    def _log(self, event: str, **kw):
        if self.audit:
            self.audit.log(event, **kw)

    def _session_for(self, sid: bytes):
        """Live session or None. Revoked/expired peers lose their sessions immediately."""
        m = self._sessions.get(sid)
        if m is None:
            return None
        if time.time() - m.created > self.session_ttl:
            del self._sessions[sid]
            return None
        if self._trust.is_revoked(m.peer):
            del self._sessions[sid]
            self._log("session.dropped", peer=m.peer.fingerprint[:16], why="revoked")
            return None
        self._sessions.move_to_end(sid)  # LRU: churn evicts idle sessions, not active ones
        return m

    def revoke(self, fingerprint: str, reason: str = "revoked") -> int:
        """Blocklist a caller and kill its live sessions. Returns sessions closed."""
        pub = next((m.peer for m in self._sessions.values() if m.peer.fingerprint == fingerprint), None)
        try:
            self._trust.revoke(fingerprint, reason, pub)
        except KeyError:
            pass  # unknown and no live session: nothing to block
        dead = [s for s, m in self._sessions.items() if m.peer.fingerprint == fingerprint]
        for s in dead:
            del self._sessions[s]
        self._log("session.revoked", peer=fingerprint[:16], closed=len(dead), reason=reason)
        return len(dead)

    def _prune(self):
        now = time.time()
        for sid in [s for s, m in self._sessions.items() if now - m.created > self.session_ttl]:
            del self._sessions[sid]
        while len(self._sessions) >= self.max_sessions:
            self._sessions.popitem(last=False)


    async def _hello(self, scope, receive, send):
        ip = (scope.get("client") or ("?",))[0]
        if not (self._hello_ip.allow(ip) and self._hello_all.allow()):
            self._log("hello.throttled", ip=ip)
            return await _respond(send, 429, b"text/plain", b"slow down")
        body = await self._read_body(receive, send)
        if body is None:
            return
        sid = _mux.new_sid()
        try:
            reply, sess = await asyncio.to_thread(server_accept, self.agent.identity,
                                                  self._trust, body, None, self._hello_replay, sid)
        except Exception as e:
            self._log("hello.rejected", why=type(e).__name__, detail=str(e)[:100])
            return await _respond(send, 403, b"text/plain", b"rejected")
        self._prune()
        mine = [s for s, m in self._sessions.items() if m.peer.fingerprint == sess.peer.fingerprint]
        for s in mine[: max(0, len(mine) - self.max_sessions_per_peer + 1)]:
            del self._sessions[s]  # a peer can only evict ITS OWN oldest sessions
        self._sessions[sid] = _mux.ServerMux(sid, sess.c2s, sess.s2c, sess.master, sess.peer)
        self._log("hello.ok", peer=sess.peer.fingerprint[:16], sid=sid.hex()[:8])
        await _respond(send, 200, QPC_TYPE, reply)


    async def _mux_request(self, scope, receive, send):
        # --- read just enough of the body to learn the session and mode ----
        buf = bytearray()
        more = True
        while len(buf) < _mux.HDR_LEN and more:
            try:
                ev = await asyncio.wait_for(receive(), self.head_timeout)
            except asyncio.TimeoutError:
                return await _respond(send, 408, b"text/plain", b"timeout")
            if ev["type"] != "http.request":
                return
            buf += ev.get("body", b"")
            more = ev.get("more_body", False)
        if len(buf) < _mux.HDR_LEN:
            return await _respond(send, 403, b"text/plain", b"rejected")
        m = self._session_for(bytes(buf[:_mux.SID_LEN]))
        if m is None:
            return await _respond(send, 401, b"text/plain", b"unknown session")
        mode = bytes(buf[_mux.SID_LEN + 8:_mux.HDR_LEN])
        ctr = int.from_bytes(buf[_mux.SID_LEN:_mux.SID_LEN + 8], "big")
        return await self._mux_request2(scope, receive, send, m, mode, ctr, buf, more)

    async def _mux_request2(self, scope, receive, send, m, mode, ctr, buf, more):
        t0, status_seen, req = time.time(), None, {}
        disconnected = asyncio.Event()
        bodyq: asyncio.Queue = asyncio.Queue()
        aborted = False
        tasks = []

        async def watch():  # outer connection closed -> tell the app
            while True:
                ev = await receive()
                if ev["type"] == "http.disconnect":
                    disconnected.set()
                    return

        try:
            if mode == b"R":
                while more:
                    ev = await asyncio.wait_for(receive(), self.idle_timeout)
                    if ev["type"] != "http.request":
                        return
                    buf += ev.get("body", b"")
                    more = ev.get("more_body", False)
                    if len(buf) > self.max_body:
                        return await _respond(send, 413, b"text/plain", b"too large")
                ctr, plain = m.open_request(bytes(buf))
                req = json.loads(plain)
                bodyq.put_nowait(base64.b64decode(req.get("b", "")))
                bodyq.put_nowait(None)
                tasks.append(asyncio.create_task(watch()))
            elif mode == b"S":
                m.precheck(ctr)
                reader = m.upload_reader(ctr)
                pending = [bytes(buf[_mux.HDR_LEN:])]
                head = None
                while head is None:  # feed until the head frame authenticates
                    if not pending:
                        if not more:
                            raise VerificationError("upload ended before head frame")
                        ev = await asyncio.wait_for(receive(), self.head_timeout)
                        if ev["type"] != "http.request":
                            return
                        more = ev.get("more_body", False)
                        pending.append(ev.get("body", b""))
                    for final, data in reader.feed(pending.pop(0)):
                        if head is None:
                            head = json.loads(data)
                            m.commit(ctr)  # authenticated: burn the counter
                        else:
                            bodyq.put_nowait(data) if data else None
                            if final:
                                bodyq.put_nowait(None)
                req = head
                total = 0

                async def pump():  # keep decrypting the upload while the app runs
                    nonlocal more, aborted, total
                    try:
                        while more or pending:
                            if not pending:
                                ev = await asyncio.wait_for(receive(), self.idle_timeout)
                                if ev["type"] != "http.request":
                                    raise VerificationError("client went away mid-upload")
                                more = ev.get("more_body", False)
                                pending.append(ev.get("body", b""))
                            for final, data in reader.feed(pending.pop(0)):
                                total += len(data)
                                if total > self.max_upload:
                                    raise VerificationError("upload too large")
                                if data:
                                    bodyq.put_nowait(data)
                                if final:
                                    bodyq.put_nowait(None)
                        reader.check_complete()
                        await watch()
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        aborted = True  # bad/truncated upload: app sees a disconnect
                        disconnected.set()
                        bodyq.put_nowait(None)
                tasks.append(asyncio.create_task(pump()))
            else:
                raise VerificationError("unknown mode")
            inner = _inner_scope(scope, req, m.peer.fingerprint)
        except Exception as e:
            for t_ in tasks:
                t_.cancel()
            self._log("request.rejected", peer=m.peer.fingerprint[:16], why=type(e).__name__,
                      detail=str(e)[:100])
            return await _respond(send, 403, b"text/plain", b"rejected")

        fp = m.peer.fingerprint
        if self._inflight[fp] >= self.max_inflight_per_peer:  # counted only AFTER authentication
            for t_ in tasks:
                t_.cancel()
            self._log("request.throttled", peer=fp[:16])
            return await _respond(send, 429, b"text/plain", b"too many requests in flight")
        self._inflight[fp] += 1
        w = m.writer(ctr)
        first = True

        async def emit(frame: bytes, more_: bool):
            nonlocal first
            if first:
                first = False
                await send({"type": "http.response.start", "status": 200,
                            "headers": [(b"content-type", STREAM_TYPE), (b"cache-control", b"no-store"),
                                        (b"x-accel-buffering", b"no")]})
            await send({"type": "http.response.body", "body": frame, "more_body": more_})

        ended = False

        async def inner_receive():
            nonlocal ended
            if not ended:
                chunk = await bodyq.get()
                if chunk is not None:
                    return {"type": "http.request", "body": chunk, "more_body": True}
                ended = True
                return {"type": "http.request", "body": b"", "more_body": False}
            await disconnected.wait()
            return {"type": "http.disconnect"}

        started = finished = want_trailers = False

        async def finish():
            nonlocal finished
            finished = True
            if aborted:  # damaged/truncated upload: never end the stream cleanly
                return
            await emit(w.frame(b"", final=True), False)
            disconnected.set()  # like a real server: response over => connection over

        async def inner_send(msg):
            nonlocal started, want_trailers, status_seen
            kind = msg["type"]
            if kind == "http.response.start" and not started:
                started = True
                status_seen = msg["status"]
                want_trailers = bool(msg.get("trailers"))
                head_ = json.dumps({"s": msg["status"], "h": [
                    [k.decode("latin1"), v.decode("latin1")] for k, v in msg.get("headers", [])
                    if k.lower() not in (b"content-length", b"transfer-encoding")]}).encode()
                await emit(w.frame(head_), True)
            elif kind == "http.response.body" and started and not finished:
                if msg.get("body"):
                    await emit(w.frame(msg["body"]), True)
                if not msg.get("more_body") and not want_trailers:
                    await finish()
            elif kind == "http.response.trailers" and started and not finished:
                await emit(w.trailers([[k.decode("latin1"), v.decode("latin1")]
                                       for k, v in msg.get("headers", [])]), True)
                if not msg.get("more_trailers"):
                    await finish()

        try:
            try:
                await self.app(inner, inner_receive, inner_send)
            except Exception:
                if not started:
                    started = True
                    await emit(w.frame(json.dumps({"s": 500, "h": []}).encode()), True)
                    await emit(w.frame(b"internal error"), True)
            if not started:  # app returned without responding
                started = True
                await emit(w.frame(json.dumps({"s": 500, "h": []}).encode()), True)
            if not finished and not aborted:
                await finish()
            elif aborted and not first:
                await emit(b"", False)  # end WITHOUT a final frame: client sees truncation
            elif aborted:
                await _respond(send, 400, b"text/plain", b"bad upload")
        except Exception:
            pass  # outer connection died mid-stream
        finally:
            self._inflight[fp] -= 1
            for t_ in tasks:
                t_.cancel()
            self._log("request", peer=m.peer.fingerprint[:16], method=req.get("m", ""),
                      path=str(req.get("p", "")).split("?")[0], status=status_seen,
                      aborted=aborted, ms=int((time.time() - t0) * 1000))

    async def _ws(self, scope, receive, send):
        first = await receive()
        if first["type"] != "websocket.connect":
            return
        await send({"type": "websocket.accept"})

        async def deny(code=4403):
            await send({"type": "websocket.close", "code": code})

        q = dict(p.split("=", 1) for p in scope["query_string"].decode().split("&") if "=" in p)
        try:
            m = self._session_for(bytes.fromhex(q.get("sid", "")))
        except ValueError:
            m = None
        if m is None:
            return await deny(4401)
        fp = m.peer.fingerprint
        if self._inflight[fp] >= self.max_inflight_per_peer:
            return await deny(4429)
        self._inflight[fp] += 1
        try:
            return await self._ws_run(scope, receive, send, m, deny)
        finally:
            self._inflight[fp] -= 1

    async def _ws_run(self, scope, receive, send, m, deny):
        try:
            msg = await asyncio.wait_for(receive(), 15)
            _, plain = m.open_request(msg.get("bytes") or b"")
            req = json.loads(plain)
            _validate({"m": "GET", "p": req["p"], "h": req.get("h", [])})
            wsid = base64.b64decode(req["w"])
            crypto = m.ws_crypto(wsid, client=False)
            path, _, query = req["p"].partition("?")
            hdrs = [(k.lower().encode(), v.encode()) for k, v in req.get("h", [])
                    if k.lower() not in HOP and not _is_peer_header(k) and k.lower() not in
                    ("sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "upgrade")]
            hdrs.append((PEER_HEADER.encode(), m.peer.fingerprint.encode()))
            hdrs.append((b"host", dict(scope["headers"]).get(b"host", b"")))
            inner = {"type": "websocket", "asgi": scope.get("asgi", {"version": "3.0"}),
                     "http_version": "1.1", "scheme": "ws" if scope.get("scheme") != "wss" else "wss",
                     "path": unquote(path), "raw_path": path.encode(), "query_string": query.encode(),
                     "root_path": scope.get("root_path", ""), "headers": hdrs,
                     "client": scope.get("client"), "server": scope.get("server"),
                     "subprotocols": req.get("sub", []), "extensions": {}, "state": {},
                     "qpc": {"peer": m.peer.fingerprint}}
        except Exception:
            return await deny()

        inbox: asyncio.Queue = asyncio.Queue(maxsize=64)  # backpressure, not unbounded memory
        inbox.put_nowait({"type": "websocket.connect"})

        async def pump():  # outer -> app
            try:
                while True:
                    ev = await receive()
                    if ev["type"] == "websocket.disconnect":
                        await inbox.put({"type": "websocket.disconnect", "code": ev.get("code", 1005)})
                        return
                    raw = ev.get("bytes")
                    if raw is None:
                        raise QPCError("plaintext websocket frame")
                    if len(raw) > self.max_ws_message + 64:
                        raise QPCError("websocket message too large")
                    pt = crypto.open(raw)
                    kind, data = pt[0], pt[1:]
                    if kind == 0:
                        await inbox.put({"type": "websocket.receive", "text": data.decode()})
                    elif kind == 1:
                        await inbox.put({"type": "websocket.receive", "bytes": data})
                    elif kind == 3:
                        await inbox.put({"type": "websocket.disconnect",
                                         "code": int.from_bytes(data[:2], "big") or 1005})
                        return
            except Exception:
                await inbox.put({"type": "websocket.disconnect", "code": 1008})

        async def inner_send(ev):
            t = ev["type"]
            if t == "websocket.accept":
                body = json.dumps({"sub": ev.get("subprotocol")}).encode()
                await send({"type": "websocket.send", "bytes": crypto.seal(b"\x02" + body)})
            elif t == "websocket.send":
                if ev.get("text") is not None:
                    frame = b"\x00" + ev["text"].encode()
                else:
                    frame = b"\x01" + (ev.get("bytes") or b"")
                await send({"type": "websocket.send", "bytes": crypto.seal(frame)})
            elif t in ("websocket.close", "websocket.http.response.start"):
                code = ev.get("code", 1000) if t == "websocket.close" else 403
                await send({"type": "websocket.send",
                            "bytes": crypto.seal(b"\x03" + code.to_bytes(2, "big"))})
                await send({"type": "websocket.close", "code": 1000})

        task = asyncio.create_task(pump())
        self._log("ws.open", peer=m.peer.fingerprint[:16], path=path)
        try:
            await self.app(inner, inbox.get, inner_send)
        except Exception:
            try:
                await inner_send({"type": "websocket.close", "code": 1011})
            except Exception:
                pass
        finally:
            task.cancel()


def _validate(req: dict) -> None:
    """Everything inside the tunnel is attacker-controlled once a peer is authenticated:
    never let it smuggle a different method, path, or header into your app."""
    if not isinstance(req.get("m"), str) or req["m"].upper() not in METHODS:
        raise ValueError("bad method")
    p = req.get("p")
    if not isinstance(p, str) or len(p) > MAX_TARGET or not _PATH.match(p):
        raise ValueError("bad path")
    hs = req.get("h", [])
    if not isinstance(hs, list) or len(hs) > MAX_HEADERS:
        raise ValueError("too many headers")
    total = 0
    for h in hs:
        if (not isinstance(h, list) or len(h) != 2 or not isinstance(h[0], str)
                or not isinstance(h[1], str) or not _TOKEN.match(h[0]) or "_" in h[0]
                or _BADVAL.search(h[1])):
            raise ValueError("bad header")  # '_' rejected: frameworks alias it to '-'
        if _is_peer_header(h[0]):
            raise ValueError("reserved header")
        total += len(h[0]) + len(h[1])
    if total > MAX_HEADER_BYTES:
        raise ValueError("headers too large")


def _is_peer_header(name: bytes | str) -> bool:
    """WSGI/Django fold '-' and '_' together, so x_qpc_peer == x-qpc-peer for many apps."""
    if isinstance(name, bytes):
        name = name.decode("latin1")
    return name.lower().replace("_", "-") == PEER_HEADER


def _scrub(scope: dict) -> dict:
    """Plaintext/pass-through traffic never gets to claim an authenticated peer."""
    s = dict(scope)
    s["headers"] = [(k, v) for k, v in scope.get("headers", []) if not _is_peer_header(k)]
    s.pop("qpc", None)
    return s


def _inner_scope(scope, req: dict, peer_fp: str) -> dict:
    _validate(req)
    target = req["p"]
    path, _, query = target.partition("?")
    hdrs = [(k.lower().encode(), v.encode()) for k, v in req.get("h", [])
            if k.lower() not in HOP and not _is_peer_header(k)]
    hdrs.append((PEER_HEADER.encode(), peer_fp.encode()))
    hdrs.append((b"host", dict(scope["headers"]).get(b"host", b"")))
    return {"type": "http", "asgi": scope.get("asgi", {"version": "3.0"}),
            "http_version": "1.1", "method": req["m"].upper(),
            "scheme": scope.get("scheme", "http"), "path": unquote(path),
            "raw_path": path.encode(), "query_string": query.encode(),
            "root_path": scope.get("root_path", ""), "headers": hdrs,
            "server": scope.get("server"), "client": scope.get("client"),
            "extensions": {"http.response.trailers": {}}, "state": dict(scope.get("state", {})),
            "qpc": {"peer": peer_fp}}


async def _run(app, scope, body: bytes):
    sent = False
    status, headers, chunks = 500, [], []

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await asyncio.Event().wait()  # until cancelled; no real disconnect to report

    async def send(m):
        nonlocal status, headers
        if m["type"] == "http.response.start":
            status = m["status"]
            headers = [[k.decode("latin1"), v.decode("latin1")] for k, v in m.get("headers", [])
                       if k.lower() not in (b"content-length", b"transfer-encoding")]
        elif m["type"] == "http.response.body":
            chunks.append(m.get("body", b""))

    try:
        await app(scope, receive, send)
    except Exception:
        return 500, [], b"internal error"
    return status, headers, b"".join(chunks)


async def _respond(send, status: int, ctype: bytes, body: bytes):
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", ctype), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
