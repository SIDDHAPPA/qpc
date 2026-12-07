"""No-code-change deployment: put QPC in front of / in front of ANY HTTP service, any language.

    qpc serve --upstream http://127.0.0.1:8000 --as server --listen 0.0.0.0:8443
        -> post-quantum-secured front door for an unmodified service on :8000
    qpc proxy --to http://host:8443 --server server --as agent --listen 127.0.0.1:9000
        -> your unmodified client talks plain HTTP to :9000; it travels over QPC

Run the upstream/clients on localhost (or a private socket) only: the sidecar is the trust boundary.
The upstream receives the verified caller in the `x-qpc-peer` header.  WebSockets are relayed too
(needs the optional `websockets` package)."""
from __future__ import annotations

import asyncio

import httpx

_HOP = {b"connection", b"keep-alive", b"proxy-authenticate", b"proxy-authorization", b"te",
        b"trailers", b"transfer-encoding", b"upgrade", b"host", b"content-length"}


class ReverseProxy:
    """Minimal streaming ASGI reverse proxy over an httpx.AsyncClient."""

    def __init__(self, client: httpx.AsyncClient, ws_opener=None):
        # ws_opener(url, headers, subprotocols) -> object with send/recv/close/subprotocol
        self.client, self.ws_opener = client, ws_opener

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                m = await receive()
                if m["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                else:
                    await self.client.aclose()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] == "websocket":
            return await self._ws(scope, receive, send)
        target = scope["raw_path"].decode("latin1") if scope.get("raw_path") else scope["path"]
        if scope.get("query_string"):
            target += "?" + scope["query_string"].decode("latin1")
        headers = [(k, v) for k, v in scope["headers"] if k.lower() not in _HOP]

        async def body():
            while True:
                m = await receive()
                if m["type"] != "http.request":
                    return
                if m.get("body"):
                    yield m["body"]
                if not m.get("more_body"):
                    return
        req = self.client.build_request(scope["method"], target, headers=headers, content=body())
        try:
            resp = await self.client.send(req, stream=True)
        except httpx.HTTPError:
            await send({"type": "http.response.start", "status": 502, "headers": []})
            await send({"type": "http.response.body", "body": b"bad gateway"})
            return
        try:
            await send({"type": "http.response.start", "status": resp.status_code,
                        "headers": [(k, v) for k, v in resp.headers.raw if k.lower() not in _HOP]})
            async for chunk in resp.aiter_raw():
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            await resp.aclose()


    async def _ws(self, scope, receive, send):
        if (await receive())["type"] != "websocket.connect":
            return
        target = scope["raw_path"].decode("latin1") if scope.get("raw_path") else scope["path"]
        if scope.get("query_string"):
            target += "?" + scope["query_string"].decode("latin1")
        url = str(self.client.base_url).rstrip("/") + target
        url = ("wss" if url.startswith("https") else "ws") + url[url.index("://"):]
        headers = [(k.decode("latin1"), v.decode("latin1")) for k, v in scope["headers"]
                   if k.lower() not in _HOP and not k.lower().startswith(b"sec-websocket-")]
        try:
            if self.ws_opener is None:
                raise RuntimeError("websocket proxying unavailable")
            up = await self.ws_opener(url, headers, list(scope.get("subprotocols") or []))
        except Exception:
            await send({"type": "websocket.close", "code": 1011})
            return
        await send({"type": "websocket.accept", "subprotocol": getattr(up, "subprotocol", None)})

        async def down():  # client -> upstream
            while True:
                m = await receive()
                if m["type"] != "websocket.receive":
                    return
                await up.send(m["text"] if m.get("text") is not None else m["bytes"])

        async def upward():  # upstream -> client
            while True:
                data = await up.recv()
                await send({"type": "websocket.send", **({"text": data} if isinstance(data, str)
                                                         else {"bytes": data})})

        tasks = [asyncio.ensure_future(down()), asyncio.ensure_future(upward())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            code = getattr(up, "close_code", None) or getattr(up, "code", None) or 1000
            try:
                await up.close()
            except Exception:
                pass
            try:
                await send({"type": "websocket.close",
                            "code": code if 1000 <= code < 5000 and code not in (1005, 1006, 1015) else 1000})
            except Exception:
                pass


async def _plain_opener(url, headers, subprotocols):
    import websockets
    return await websockets.connect(url, additional_headers=headers, subprotocols=subprotocols or None)


def upstream_app(upstream_url: str) -> ReverseProxy:
    return ReverseProxy(httpx.AsyncClient(base_url=upstream_url, timeout=60, follow_redirects=False),
                        ws_opener=_plain_opener)


def local_proxy_app(agent, remote_url: str, server: str) -> ReverseProxy:
    from .http import AsyncQPCTransport
    from .ws import connect
    transport = AsyncQPCTransport(agent, server)

    async def opener(url, headers, subprotocols):
        return await connect(transport, url, headers=headers, subprotocols=subprotocols)
    return ReverseProxy(httpx.AsyncClient(base_url=remote_url, timeout=60, follow_redirects=False,
                                          transport=transport), ws_opener=opener)
