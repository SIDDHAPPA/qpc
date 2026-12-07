"""Interactive forward-secret channel (transport-agnostic).

1. Client -> Server  ClientHello: client identity, EPHEMERAL hybrid KEM key,
                     nonce, timestamp, expected server fingerprint; signed.
2. Server -> Client  ServerHello: server identity, KEM ciphertext, nonce;
                     signature over the whole transcript.
Both sides derive directional AES-256-GCM keys from the KEM secret and the
transcript hash. Ephemeral keys are discarded, so recorded traffic cannot be
decrypted later even if long-term keys leak (forward secrecy)."""
from __future__ import annotations

import hashlib
import os
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import kem, sig
from ._wire import WireError, pack, unpack
from .errors import QPCError, UntrustedPeer, VerificationError
from .identity import Identity, PublicIdentity
from .trust import TrustStore

CH_CTX, SH_CTX = b"qpc-client-hello-v1", b"qpc-server-hello-v1"
SKEW = 60
MAX_RECORDS = 2**32


class HelloReplayCache:
    """Rejects a ClientHello seen twice inside the freshness window, so a
    recorded hello can't be replayed to burn server session slots."""

    def __init__(self):
        self._seen: dict[bytes, float] = {}

    def check_and_add(self, hello: bytes) -> None:
        now = time.time()
        for k in [k for k, e in self._seen.items() if e < now]:
            del self._seen[k]
        h = hashlib.sha256(hello).digest()
        if h in self._seen:
            raise VerificationError("client hello replayed")
        self._seen[h] = now + 2 * SKEW


class Session:
    """Established channel: ordered, authenticated, encrypted records."""

    def __init__(self, send_key: bytes, recv_key: bytes, peer: PublicIdentity,
                 c2s: bytes = b"", s2c: bytes = b"", master: bytes = b"", sid: bytes = b""):
        self.peer, self.sid = peer, sid
        self._send_key, self._recv_key = send_key, recv_key
        self.c2s, self.s2c, self.master = c2s, s2c, master  # for the HTTP/WS mux layer
        self._send, self._recv = AESGCM(send_key), AESGCM(recv_key)
        self._sn = self._rn = 0

    def seal(self, data: bytes, aad: bytes = b"") -> bytes:
        if self._sn >= MAX_RECORDS:
            raise QPCError("session exhausted; reconnect")
        ctr = self._sn.to_bytes(8, "big")
        self._sn += 1
        return ctr + self._send.encrypt(b"\0\0\0\0" + ctr, data, aad)

    def open(self, record: bytes, aad: bytes = b"") -> bytes:
        if len(record) < 8 + 16:
            raise VerificationError("short record")
        ctr = record[:8]
        if int.from_bytes(ctr, "big") != self._rn:
            raise VerificationError("record out of order, replayed or dropped")
        try:
            pt = self._recv.decrypt(b"\0\0\0\0" + ctr, record[8:], aad)
        except Exception as e:
            raise VerificationError("record failed authentication") from e
        self._rn += 1
        return pt


def _sub(key: bytes, label: bytes) -> bytes:
    """Domain-separated sub-key: TCP records never share a key with the HTTP/WebSocket mux."""
    return HKDF(hashes.SHA256(), 32, salt=None, info=b"qpc-subkey-" + label).derive(key)


def _keys(ss: bytes, ch: bytes, sh_body: bytes) -> tuple[bytes, bytes, bytes]:
    h = hashlib.sha256(ch + sh_body).digest()
    okm = HKDF(hashes.SHA256(), 96, salt=h, info=b"qpc-session-v1").derive(ss)
    return okm[:32], okm[32:64], okm[64:]  # client->server, server->client, master


class ClientHandshake:
    def __init__(self, me: Identity, trust: TrustStore, server_name: str | None = None,
                 expected_server: PublicIdentity | None = None):
        self.me, self.trust, self.server_name = me, trust, server_name
        self.expected = expected_server
        self._pk, self._sk = kem.keygen()
        self._hello = b""

    def hello(self) -> bytes:
        efp = bytes.fromhex(self.expected.fingerprint) if self.expected else b""
        body = pack(b"QPCH1", self.me.public.to_bytes(), self._pk, os.urandom(32),
                    int(time.time()).to_bytes(8, "big"), efp)
        self._hello = pack(body, self.me.sign(body, CH_CTX))
        return self._hello

    def finish(self, server_hello: bytes) -> Session:
        try:
            body, signature = unpack(server_hello, 2)
            magic, spub, ct, sid = unpack(body, 4)
            server = PublicIdentity.from_bytes(spub)
        except (WireError, ValueError) as e:
            raise VerificationError("malformed server hello") from e
        if magic != b"QPCS1":
            raise VerificationError("bad server hello")
        if self.expected and server.fingerprint != self.expected.fingerprint:
            raise UntrustedPeer("server identity differs from the expected one")
        if not sig.verify(server.sig_pk, self._hello + body, signature, SH_CTX):
            raise VerificationError("bad server signature")
        self.trust.check(server, self.server_name)
        ss = kem.decaps(self._sk, ct, hashlib.sha256(self._hello).digest())
        self._sk = b""  # drop ephemeral secret reference
        c2s, s2c, master = _keys(ss, self._hello, body)
        return Session(_sub(c2s, b"tcp"), _sub(s2c, b"tcp"), server, c2s, s2c, master, sid)


def server_accept(me: Identity, trust: TrustStore, client_hello: bytes,
                  client_name: str | None = None,
                  replay: HelloReplayCache | None = None,
                  sid: bytes = b"") -> tuple[bytes, Session]:
    """`sid` (HTTP session id) is placed inside the SIGNED server hello, so an on-path
    attacker cannot swap it."""
    try:
        body, signature = unpack(client_hello, 2)
        magic, cpub, epk, _nonce, ts, efp = unpack(body, 6)
        client = PublicIdentity.from_bytes(cpub)
    except (WireError, ValueError) as e:
        raise VerificationError("malformed client hello") from e
    if magic != b"QPCH1" or len(epk) != kem.PK_LEN:
        raise VerificationError("bad client hello")
    if abs(time.time() - int.from_bytes(ts, "big")) > SKEW:
        raise VerificationError("client hello is stale")
    if efp and efp.hex() != me.fingerprint:
        raise VerificationError("client hello addressed to a different server")
    if trust.mode == "strict" and not trust.is_pinned(client):
        raise UntrustedPeer("client identity is not pinned")  # cheap reject: no ML-DSA verify
    if not sig.verify(client.sig_pk, body, signature, CH_CTX):
        raise VerificationError("bad client signature")
    trust.check(client, client_name)
    if replay is not None:
        replay.check_and_add(client_hello)  # after signature check: forgeries can't fill it
    try:
        ct, ss = kem.encaps(epk, hashlib.sha256(client_hello).digest())
    except Exception as e:  # e.g. low-order X25519 point
        raise VerificationError("invalid ephemeral key") from e
    sh_body = pack(b"QPCS1", me.public.to_bytes(), ct, sid)
    reply = pack(sh_body, me.sign(client_hello + sh_body, SH_CTX))
    c2s, s2c, master = _keys(ss, client_hello, sh_body)
    return reply, Session(_sub(s2c, b"tcp"), _sub(c2s, b"tcp"), client, c2s, s2c, master, sid)
