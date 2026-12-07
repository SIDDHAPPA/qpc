"""asyncio TCP transport: secure connect()/serve() in a few lines."""
from __future__ import annotations

import asyncio
from typing import Awaitable, Callable

from .channel import ClientHandshake, HelloReplayCache, Session, server_accept
from .errors import QPCError
from .identity import Identity, PublicIdentity
from .trust import TrustStore

MAX_FRAME = 16 * 1024 * 1024
HANDSHAKE_TIMEOUT = 15


async def _write(w: asyncio.StreamWriter, data: bytes) -> None:
    w.write(len(data).to_bytes(4, "big") + data)
    await w.drain()


async def _read(r: asyncio.StreamReader) -> bytes:
    n = int.from_bytes(await r.readexactly(4), "big")
    if n > MAX_FRAME:
        raise QPCError("frame too large")
    return await r.readexactly(n)


class SecureConnection:
    def __init__(self, session: Session, reader, writer):
        self.session, self._r, self._w = session, reader, writer

    @property
    def peer(self) -> PublicIdentity:
        return self.session.peer

    async def send(self, data: bytes) -> None:
        await _write(self._w, self.session.seal(data))

    async def recv(self) -> bytes:
        return self.session.open(await _read(self._r))

    async def close(self) -> None:
        self._w.close()
        try:
            await self._w.wait_closed()
        except Exception:
            pass


async def connect(host: str, port: int, identity: Identity,
                  trust: TrustStore | None = None, server_name: str | None = None,
                  expected_server: PublicIdentity | None = None) -> SecureConnection:
    trust = trust or TrustStore.default()
    r, w = await asyncio.open_connection(host, port)
    try:
        hs = ClientHandshake(identity, trust, server_name or f"{host}:{port}", expected_server)
        await _write(w, hs.hello())
        session = hs.finish(await asyncio.wait_for(_read(r), HANDSHAKE_TIMEOUT))
    except BaseException:
        w.close()
        raise
    return SecureConnection(session, r, w)


async def serve(identity: Identity, handler: Callable[[SecureConnection], Awaitable[None]],
                host: str = "127.0.0.1", port: int = 0,
                trust: TrustStore | None = None,
                allow_unknown_clients: bool = False) -> asyncio.base_events.Server:
    trust = trust or TrustStore.default()
    if trust.mode != "strict":
        if not allow_unknown_clients:
            raise ValueError("TCP server would trust unknown clients (TOFU). Use a strict TrustStore / "
                             "Agent(strict=True) with pinned peers, or pass allow_unknown_clients=True.")
        trust = TrustStore(None, "open")  # accept anyone, pin and persist nobody
    replay = HelloReplayCache()

    async def on_client(r, w):
        conn = None
        try:
            hello = await asyncio.wait_for(_read(r), HANDSHAKE_TIMEOUT)
            reply, session = server_accept(identity, trust, hello, replay=replay)
            await _write(w, reply)
            conn = SecureConnection(session, r, w)
            await handler(conn)
        except Exception:
            pass  # drop silently: never leak why a handshake failed
        finally:
            w.close()

    return await asyncio.start_server(on_client, host, port)
