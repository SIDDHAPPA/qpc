"""The 3-line API. An Agent owns an identity, a trust store and everything
else needed to talk securely to other agents/services."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from . import envelope, net
from .envelope import ReplayCache, SqliteReplayCache
from .identity import Identity, PublicIdentity, home
from .trust import TrustStore

Payload = bytes | str | dict | list


def _to_bytes(data: Payload) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode()
    return json.dumps(data, separators=(",", ":")).encode()


@dataclass
class Message:
    data: bytes
    sender: PublicIdentity
    msg_id: bytes = b""
    aad: bytes = b""

    def text(self) -> str:
        return self.data.decode()

    def json(self) -> Any:
        return json.loads(self.data)


class Agent:
    def __init__(self, name: str = "default", *, passphrase: str | None = None,
                 strict: bool = False, directory: str | None = None, audit=None,
                 replay=None):
        d = directory or home()
        self.name, self._dir, self._passphrase, self.audit = name, d, passphrase, audit
        self.identity = Identity.load_or_create(name, passphrase, d)
        self.trust = TrustStore(f"{d}/trust.json", "strict" if strict else "tofu", audit)
        # durable + multi-process safe by default; pass replay=ReplayCache() for in-memory only
        self._replay = replay if replay is not None else SqliteReplayCache(f"{d}/{name}.replay.db")

    @property
    def card(self) -> str:
        """Public identity string. Share it; it contains no secrets."""
        return self.identity.public.to_card()

    @property
    def fingerprint(self) -> str:
        return self.identity.fingerprint

    # ---- key lifecycle -------------------------------------------------
    def revocation_certificate(self, reason: str = "key compromised") -> bytes:
        """Make this ready-to-publish certificate NOW and store it offline."""
        from . import lifecycle
        return lifecycle.make_revocation(self.identity, reason)

    def rotate(self, grace_seconds: int = 7 * 86400) -> bytes:
        """New keys now; returns a statement peers apply with `agent.apply()` so they follow
        you. The old key keeps working for `grace_seconds`, then is refused. The old secret
        key file is archived under <dir>/retired/ (delete it once the grace window ends)."""
        import os
        import shutil
        from pathlib import Path
        from . import lifecycle
        old = self.identity
        new = Identity.generate()
        stmt = lifecycle.make_rotation(old, new, grace_seconds)
        keyfile = Path(self._dir) / f"{self.name}.key"
        retired = Path(self._dir) / "retired"
        retired.mkdir(parents=True, exist_ok=True)
        if keyfile.exists():
            shutil.copy2(keyfile, retired / f"{old.fingerprint[:16]}.key")
            os.chmod(retired / f"{old.fingerprint[:16]}.key", 0o600)
        new.save(keyfile, self._passphrase)
        self.identity = new
        if self.audit:
            self.audit.log("key.rotate", old=old.fingerprint, new=new.fingerprint, grace=grace_seconds)
        return stmt

    def revoke_peer(self, name_or_fp: str, reason: str = "revoked") -> str:
        return self.trust.revoke(name_or_fp, reason)

    def apply(self, statement: bytes) -> str:
        """Apply a peer's revocation certificate or rotation statement."""
        return self.trust.apply(statement)

    def add_peer(self, name: str, card: str) -> PublicIdentity:
        """Pin a peer's identity (do this over a channel you already trust)."""
        pub = PublicIdentity.from_card(card)
        self.trust.pin(pub, name)
        return pub

    def _resolve(self, to: str | PublicIdentity) -> PublicIdentity:
        if isinstance(to, PublicIdentity):
            return to
        if to.startswith("qpc1:"):
            return PublicIdentity.from_card(to)
        pub = self.trust.get(to)
        if not pub:
            raise KeyError(f"unknown peer {to!r}; call add_peer() first")
        return pub

    # ---- store-and-forward messages ----------------------------------
    def seal(self, to: str | PublicIdentity, data: Payload, ttl: int = 300,
             aad: bytes = b"", msg_id: bytes | None = None) -> bytes:
        return envelope.seal(self.identity, self._resolve(to), _to_bytes(data), ttl, aad, msg_id)

    def open(self, blob: bytes, sender: str | None = None) -> Message:
        o = envelope.open_envelope(self.identity, blob, self.trust, self._replay, sender)
        return Message(o.plaintext, o.sender, o.msg_id, o.aad)

    # ---- live channels -------------------------------------------------
    async def connect(self, host: str, port: int, server: str | None = None):
        pub = self._resolve(server) if server else None
        return await net.connect(host, port, self.identity, self.trust,
                                 server_name=server, expected_server=pub)

    async def serve(self, handler, host: str = "127.0.0.1", port: int = 0,
                    allow_unknown_clients: bool = False):
        return await net.serve(self.identity, handler, host, port, self.trust, allow_unknown_clients)
