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

from .agent import Agent

QPC_TYPE = b"application/qpc"
WELL_KNOWN = "/.well-known/qpc"
PEER_HEADER = "x-qpc-peer"
HOP = {"host", "content-length", "connection", "transfer-encoding", "keep-alive",
       "upgrade", "te", "trailer", PEER_HEADER}


class QPCMiddleware:
    def __init__(self, app, agent: Agent, *, require: bool = True,
                 allow_unknown_clients: bool = False, max_body: int = 8 * 1024 * 1024):
        if agent.trust.mode != "strict" and not allow_unknown_clients:
            raise ValueError(
                "server agent trusts unknown clients (TOFU). Use Agent(..., strict=True) "
                "and agent.add_peer() for each allowed client, or pass "
                "allow_unknown_clients=True to accept anyone who can reach you.")
        self.app, self.agent, self.require, self.max_body = app, agent, require, max_body

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            if self.require:
                if scope["type"] == "websocket":
                    await receive()
                    await send({"type": "websocket.close", "code": 1008})
                return
            return await self.app(scope, receive, send)
        headers = {k.lower(): v for k, v in scope["headers"]}
        if scope["method"] == "GET" and scope["path"] == WELL_KNOWN:
            return await _respond(send, 200, b"text/plain", self.agent.card.encode())
        is_qpc = (scope["method"] == "POST"
                  and headers.get(b"content-type", b"").split(b";")[0].strip() == QPC_TYPE)
        if not is_qpc:
            if self.require:
                return await _respond(send, 426, b"text/plain", b"qpc required")
            return await self.app(scope, receive, send)
        await self._handle(scope, receive, send)

    async def _handle(self, scope, receive, send):
        body = bytearray()
        while True:
            m = await receive()
            if m["type"] != "http.request":
                return
            body += m.get("body", b"")
            if len(body) > self.max_body:
                return await _respond(send, 413, b"text/plain", b"too large")
            if not m.get("more_body"):
                break
        try:  # crypto is CPU-bound: keep the event loop free
            msg = await asyncio.to_thread(self.agent.open, bytes(body))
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


def _inner_scope(scope, req: dict, peer_fp: str) -> dict:
    target = req["p"]
    path, _, query = target.partition("?")
    hdrs = [(k.lower().encode(), v.encode()) for k, v in req.get("h", [])
            if k.lower() not in HOP]
    hdrs.append((PEER_HEADER.encode(), peer_fp.encode()))
    hdrs.append((b"host", dict(scope["headers"]).get(b"host", b"")))
    return {"type": "http", "asgi": scope.get("asgi", {"version": "3.0"}),
            "http_version": "1.1", "method": req["m"].upper(),
            "scheme": scope.get("scheme", "http"), "path": unquote(path),
            "raw_path": path.encode(), "query_string": query.encode(),
            "root_path": scope.get("root_path", ""), "headers": hdrs,
            "server": scope.get("server"), "client": scope.get("client"),
            "extensions": {}, "state": dict(scope.get("state", {})),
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
