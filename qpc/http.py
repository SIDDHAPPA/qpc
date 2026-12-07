"""Client side of the HTTP middleware.

* SecureHTTPClient: stdlib-only, `client.get("/x")`, `client.post("/y", json=...)`
* QPCTransport / AsyncQPCTransport: drop-in `transport=` for httpx, which
  makes httpx-based SDKs (MCP, OpenAI, Anthropic, ...) speak QPC unchanged.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import urllib.request
from dataclasses import dataclass, field

from .agent import Agent
from .asgi import HOP, QPC_TYPE, WELL_KNOWN
from .errors import UntrustedPeer, VerificationError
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


class SecureHTTPClient:
    def __init__(self, base_url: str, agent: Agent, server: str | None = None, io=None):
        """`server`: peer name or card to pin. If omitted, the server's identity is
        fetched from /.well-known/qpc and checked by the agent's trust policy
        (TOFU pins on first contact: use `server=` for real security)."""
        self.base, self.agent, self.io = base_url.rstrip("/"), agent, io or _Urllib()
        self._core: _Core | None = None
        self._server = server

    def _ensure(self) -> _Core:
        if not self._core:
            if self._server:
                pub = self.agent._resolve(self._server)
            else:
                pub = PublicIdentity.from_card(self.io.get(self.base + WELL_KNOWN).decode())
            self.agent.trust.check(pub, self.base)
            self._core = _Core(self.agent, pub)
        return self._core

    def request(self, method: str, path: str, *, json_body=None, body: bytes = b"",
                headers=()) -> Response:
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
    class QPCTransport(httpx.BaseTransport):
        def __init__(self, agent: Agent, server: str | PublicIdentity,
                     inner: httpx.BaseTransport | None = None):
            self._core = _Core(agent, agent._resolve(server))
            self._inner = inner or httpx.HTTPTransport()

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            body = request.read()
            blob, rid = self._core.prepare(request.method, _target(request.url),
                                           request.headers.multi_items(), body)
            wrapper = httpx.Request("POST", request.url.copy_with(raw_path=ENDPOINT.encode()),
                                    content=blob, headers={"content-type": QPC_TYPE.decode()})
            r = self._inner.handle_request(wrapper)
            r.read()
            res = self._core.finish(r.status_code, r.content, rid)
            return httpx.Response(res.status, headers=res.headers, content=res.body)

    class AsyncQPCTransport(httpx.AsyncBaseTransport):
        def __init__(self, agent: Agent, server: str | PublicIdentity,
                     inner: httpx.AsyncBaseTransport | None = None):
            self._core = _Core(agent, agent._resolve(server))
            self._inner = inner or httpx.AsyncHTTPTransport()

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            body = await request.aread()
            blob, rid = await asyncio.to_thread(
                self._core.prepare, request.method, _target(request.url),
                request.headers.multi_items(), body)
            wrapper = httpx.Request("POST", request.url.copy_with(raw_path=ENDPOINT.encode()),
                                    content=blob, headers={"content-type": QPC_TYPE.decode()})
            r = await self._inner.handle_async_request(wrapper)
            await r.aread()
            res = await asyncio.to_thread(self._core.finish, r.status_code, r.content, rid)
            return httpx.Response(res.status, headers=res.headers, content=res.body)
