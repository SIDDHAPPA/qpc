"""One-shot sealed messages (store-and-forward): encrypted to the recipient's
hybrid KEM key, signed by the sender's hybrid signature key, bound to the
recipient, time-limited and replay-protected."""
from __future__ import annotations

import hashlib
import heapq
import os
import sqlite3
import threading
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


MAX_TTL = 3600  # an envelope may not claim validity longer than this


class ReplayCache:
    """Remembers (sender, msg_id) until expiry. Bounded: when full of UNEXPIRED entries it
    refuses new messages (fail closed) rather than risk forgetting one and allowing a replay."""

    def __init__(self, max_entries: int = 200_000):
        self.max_entries = max_entries
        self._seen: dict[tuple, float] = {}
        self._heap: list[tuple[float, tuple]] = []

    def check_and_add(self, sender: str | bytes, msg_id: bytes, expires: float) -> None:
        now = time.time()
        while self._heap and self._heap[0][0] < now:
            _, k = heapq.heappop(self._heap)
            if self._seen.get(k, 1e18) < now:
                del self._seen[k]
        key = (sender, msg_id)
        if key in self._seen:
            raise ReplayError("message already processed")
        if len(self._seen) >= self.max_entries:
            raise VerificationError("replay cache full; try again later")
        exp = min(expires, now + MAX_TTL) + SKEW
        self._seen[key] = exp
        heapq.heappush(self._heap, (exp, key))


class SqliteReplayCache:
    """Same contract as ReplayCache, but durable and shared: survives restarts and is safe
    across several worker processes using the same file (SQLite takes a write lock per check,
    so two processes cannot both accept the same message). Fails closed on any storage error."""

    def __init__(self, path: str, max_entries: int = 1_000_000):
        self.max_entries = max_entries
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        os.close(fd)
        self._db = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
        self._lock = threading.Lock()
        for attempt in range(100):  # several workers may open a fresh file at once
            try:
                with self._lock:
                    self._db.execute("PRAGMA journal_mode=WAL")
                    self._db.execute("PRAGMA synchronous=FULL")
                    self._db.execute("CREATE TABLE IF NOT EXISTS seen (k BLOB PRIMARY KEY, exp REAL NOT NULL)")
                    self._db.execute("CREATE INDEX IF NOT EXISTS seen_exp ON seen(exp)")
                break
            except sqlite3.OperationalError:
                if attempt == 99:
                    raise
                time.sleep(0.05)

    def check_and_add(self, sender: str | bytes, msg_id: bytes, expires: float) -> None:
        now = time.time()
        s = sender.encode() if isinstance(sender, str) else sender
        key = hashlib.sha256(len(s).to_bytes(4, "big") + s + msg_id).digest()
        exp = min(expires, now + MAX_TTL) + SKEW
        try:
            with self._lock:
                self._db.execute("BEGIN IMMEDIATE")
                try:
                    self._db.execute("DELETE FROM seen WHERE exp < ?", (now,))
                    if self._db.execute("SELECT 1 FROM seen WHERE k=?", (key,)).fetchone():
                        self._db.execute("ROLLBACK")
                        raise ReplayError("message already processed")
                    if self._db.execute("SELECT COUNT(*) FROM seen").fetchone()[0] >= self.max_entries:
                        self._db.execute("ROLLBACK")
                        raise VerificationError("replay cache full; try again later")
                    self._db.execute("INSERT INTO seen VALUES (?,?)", (key, exp))
                    self._db.execute("COMMIT")
                except sqlite3.Error:
                    self._db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as e:
            raise VerificationError("replay cache unavailable; refusing (fail closed)") from e

    def close(self) -> None:
        self._db.close()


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
    if exp_i - ts_i > MAX_TTL or exp_i > now + MAX_TTL + SKEW:
        raise VerificationError("envelope lifetime too long")
    from . import sig
    if not sig.verify(sender.sig_pk, header + body, signature, SIG_CTX):
        raise VerificationError("bad signature")
    trust.check(sender, sender_name)
    if replay is not None:
        replay.check_and_add(sender.fingerprint, msg_id, exp_i)
    key = me.decaps(kem_ct, hashlib.sha256(header).digest())
    try:
        pt = aead.decrypt(key, nonce, ct, header)
    except Exception as e:
        raise VerificationError("decryption failed") from e
    return Opened(pt, sender, msg_id, ts_i, aad)
