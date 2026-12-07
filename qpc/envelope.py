"""One-shot sealed messages (store-and-forward): encrypted to the recipient's
hybrid KEM key, signed by the sender's hybrid signature key, bound to the
recipient, time-limited and replay-protected."""
from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass

from . import aead
from ._wire import WireError, pack, unpack
from .errors import ReplayError, VerificationError
from .identity import Identity, PublicIdentity
from .kem import encaps
from .trust import TrustStore

SIG_CTX = b"qpc-envelope-v1"
SKEW = 60  # seconds of clock skew tolerated


class ReplayCache:
    def __init__(self):
        self._seen: dict[bytes, float] = {}

    def check_and_add(self, msg_id: bytes, expires: float) -> None:
        now = time.time()
        for k in [k for k, e in self._seen.items() if e < now]:
            del self._seen[k]
        if msg_id in self._seen:
            raise ReplayError("message already processed")
        self._seen[msg_id] = expires + SKEW


@dataclass
class Opened:
    plaintext: bytes
    sender: PublicIdentity
    msg_id: bytes
    timestamp: int
    aad: bytes = b""


def seal(sender: Identity, recipient: PublicIdentity, plaintext: bytes,
         ttl: int = 300, aad: bytes = b"", msg_id: bytes | None = None) -> bytes:
    now = int(time.time())
    msg_id = msg_id or os.urandom(16)
    rfp = bytes.fromhex(recipient.fingerprint)
    header = pack(b"QPCE1", sender.public.to_bytes(), rfp,
                  now.to_bytes(8, "big"), (now + ttl).to_bytes(8, "big"), msg_id, aad)
    kem_ct, key = encaps(recipient.kem_pk, hashlib.sha256(header).digest())
    nonce, ct = aead.encrypt(key, plaintext, header)
    body = pack(kem_ct, nonce, ct)
    signature = sender.sign(header + body, SIG_CTX)
    return pack(header, body, signature)


def open_envelope(me: Identity, blob: bytes, trust: TrustStore,
                  replay: ReplayCache | None = None,
                  sender_name: str | None = None) -> Opened:
    try:
        header, body, signature = unpack(blob, 3)
        magic, spub, rfp, ts, exp, msg_id, aad = unpack(header, 7)
        kem_ct, nonce, ct = unpack(body, 3)
        sender = PublicIdentity.from_bytes(spub)
    except (WireError, ValueError) as e:
        raise VerificationError("malformed envelope") from e
    if magic != b"QPCE1":
        raise VerificationError("unknown envelope version")
    if rfp.hex() != me.fingerprint:
        raise VerificationError("envelope not addressed to this identity")
    ts_i, exp_i, now = int.from_bytes(ts, "big"), int.from_bytes(exp, "big"), time.time()
    if ts_i > now + SKEW or exp_i + SKEW < now:
        raise VerificationError("envelope expired or from the future")
    from . import sig
    if not sig.verify(sender.sig_pk, header + body, signature, SIG_CTX):
        raise VerificationError("bad signature")
    trust.check(sender, sender_name)
    if replay is not None:
        replay.check_and_add(msg_id, exp_i)
    key = me.decaps(kem_ct, hashlib.sha256(header).digest())
    try:
        pt = aead.decrypt(key, nonce, ct, header)
    except Exception as e:
        raise VerificationError("decryption failed") from e
    return Opened(pt, sender, msg_id, ts_i, aad)
