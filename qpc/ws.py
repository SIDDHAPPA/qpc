"""Secure WebSockets over a QPC session.

    t = AsyncQPCTransport(agent, SERVER_CARD)
    async with await qpc.ws.connect(t, "ws://host:8000/chat") as ws:
        await ws.send("hello"); print(await ws.recv())

Needs the optional `websockets` package (or pass your own `opener`)."""
from __future__ import annotations

import base64
import json
import os

from .asgi import WS_PATH
from .errors import QPCError


class WebSocketClosed(QPCError):
    def __init__(self, code: int):
        super().__init__(f"websocket closed ({code})")
        self.code = code


class SecureWebSocket:
    def __init__(self, raw, crypto, subprotocol=None):
        self._raw, self._c, self.subprotocol, self._closed = raw, crypto, subprotocol, False

    async def send(self, data: str | bytes) -> None:
        frame = (b"\x00" + data.encode()) if isinstance(data, str) else (b"\x01" + data)
        await self._raw.send(self._c.seal(frame))

    async def recv(self) -> str | bytes:
        raw = await self._raw.recv()
        if isinstance(raw, str):
            raise QPCError("plaintext frame on a secure websocket")
        pt = self._c.open(raw)
        kind, data = pt[0], pt[1:]
        if kind == 0:
            return data.decode()
        if kind == 1:
            return data
        if kind == 3:
            self._closed = True
            raise WebSocketClosed(int.from_bytes(data[:2], "big"))
        raise QPCError("unexpected control frame")

    async def close(self, code: int = 1000) -> None:
        if not self._closed:
            self._closed = True
            try:
                await self._raw.send(self._c.seal(b"\x03" + code.to_bytes(2, "big")))
            except Exception:
                pass
        await self._raw.close()

    async def __aenter__(self): return self
    async def __aexit__(self, *exc): await self.close()
    def __aiter__(self): return self

    async def __anext__(self):
        try:
            return await self.recv()
        except WebSocketClosed:
            raise StopAsyncIteration


async def connect(transport, url: str, headers=(), subprotocols=(), opener=None) -> SecureWebSocket:
    import httpx
    u = httpx.URL(url)
    http_url = u.copy_with(scheme="https" if u.scheme == "wss" else "http")
    mux = await transport.ensure_mux(httpx.Request("GET", http_url))
    wsid = os.urandom(16)
    blob, _ = mux.seal_request(json.dumps({
        "p": u.raw_path.decode(), "w": base64.b64encode(wsid).decode(),
        "h": [[k, v] for k, v in headers], "sub": list(subprotocols)}).encode())
    if opener is None:
        import websockets
        opener = websockets.connect
    outer = u.copy_with(raw_path=f"{WS_PATH}?sid={mux.sid.hex()}".encode())
    raw = await opener(str(outer))
    crypto = mux.ws_crypto(wsid, client=True)
    await raw.send(blob)
    first = await raw.recv()
    if isinstance(first, str):
        raise QPCError("server did not use the secure websocket protocol")
    pt = crypto.open(first)
    if pt[:1] == b"\x03":
        await raw.close()
        raise WebSocketClosed(int.from_bytes(pt[1:3], "big"))
    if pt[:1] != b"\x02":
        raise QPCError("bad websocket accept frame")
    return SecureWebSocket(raw, crypto, json.loads(pt[1:]).get("sub"))
