"""Cheap, concurrency-safe records on top of ONE authenticated handshake.

After a single hybrid handshake (the only place signatures are used), every
HTTP request/response costs just AES-256-GCM:

* requests are independent records (counter inside a replay window), so they
  may be concurrent and arrive out of order;
* responses are a stream of frames that carry a "final" flag, so truncation
  of a stream is detected;
* each WebSocket derives its own keys and uses strictly ordered frames.
"""
from __future__ import annotations

import json
import os
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import QPCError, ReplayError, VerificationError

WINDOW = 4096
MAX_FRAME = 17 * 1024 * 1024
SID_LEN = 16
HDR_LEN = SID_LEN + 8 + 1  # sid | counter | mode byte (R = one record, S = framed stream)


def _req_nonce(ctr: int) -> bytes:
    return b"\xff\xff\xff\xff" + ctr.to_bytes(8, "big")


def _res_nonce(i: int, ctr: int) -> bytes:
    return i.to_bytes(4, "big") + ctr.to_bytes(8, "big")


class FrameWriter:
    """Encrypts a sequence of frames. `label` separates directions/uses (b"res", b"up")."""

    def __init__(self, key: bytes, sid: bytes, ctr: int, label: bytes = b"res"):
        self._aead, self._ctr, self._i = AESGCM(key), ctr, 0
        self._aad = label + sid + ctr.to_bytes(8, "big")

    def _seal(self, flag: bytes, data: bytes) -> bytes:
        if self._i >= 2**32 - 1:
            raise QPCError("stream too long")
        ct = self._aead.encrypt(_res_nonce(self._i, self._ctr), flag + data, self._aad)
        self._i += 1
        return len(ct).to_bytes(4, "big") + ct

    def frame(self, data: bytes, final: bool = False) -> bytes:
        return self._seal(b"\x01" if final else b"\x00", data)

    def trailers(self, headers: list) -> bytes:
        return self._seal(b"\x02", json.dumps(headers).encode())


class FrameReader:
    def __init__(self, key: bytes, sid: bytes, ctr: int, label: bytes = b"res"):
        self._aead, self._ctr, self._i = AESGCM(key), ctr, 0
        self._aad = label + sid + ctr.to_bytes(8, "big")
        self._buf = bytearray()
        self.done = False
        self.trailers: list | None = None

    def feed(self, data: bytes) -> list[tuple[bool, bytes]]:
        """Returns [(is_final, payload)]. Trailer frames are stored in `.trailers`."""
        self._buf += data
        out = []
        while len(self._buf) >= 4:
            n = int.from_bytes(self._buf[:4], "big")
            if n > MAX_FRAME:
                raise VerificationError("frame too large")
            if len(self._buf) < 4 + n:
                break
            ct = bytes(self._buf[4:4 + n])
            del self._buf[:4 + n]
            if self.done:
                raise VerificationError("data after end of stream")
            try:
                pt = self._aead.decrypt(_res_nonce(self._i, self._ctr), ct, self._aad)
            except Exception as e:
                raise VerificationError("stream frame failed authentication") from e
            self._i += 1
            flag = pt[:1]
            if flag == b"\x02":
                self.trailers = json.loads(pt[1:])
                continue
            self.done = flag == b"\x01"
            out.append((self.done, pt[1:]))
        return out

    @property
    def started(self) -> bool:
        return self._i > 0

    def check_complete(self) -> None:
        if not self.done:
            raise VerificationError("stream truncated")


class _WSCrypto:
    """Strictly ordered frames for one WebSocket."""

    def __init__(self, send_key: bytes, recv_key: bytes):
        self._s, self._r = AESGCM(send_key), AESGCM(recv_key)
        self._sn = self._rn = 0

    def seal(self, plain: bytes) -> bytes:
        n, self._sn = self._sn, self._sn + 1
        return self._s.encrypt(b"\0\0\0\0" + n.to_bytes(8, "big"), plain, b"qpc-ws")

    def open(self, blob: bytes) -> bytes:
        try:
            pt = self._r.decrypt(b"\0\0\0\0" + self._rn.to_bytes(8, "big"), blob, b"qpc-ws")
        except Exception as e:
            raise VerificationError("websocket frame failed authentication") from e
        self._rn += 1
        return pt


def _ws_keys(master: bytes, sid: bytes, wsid: bytes) -> tuple[bytes, bytes]:
    okm = HKDF(hashes.SHA256(), 64, salt=None, info=b"qpc-ws" + sid + wsid).derive(master)
    return okm[:32], okm[32:]


class _Mux:
    def __init__(self, sid: bytes, c2s: bytes, s2c: bytes, master: bytes, peer):
        self.sid, self.peer, self.master = sid, peer, master
        self._c2s, self._s2c = c2s, s2c
        self.created = self.last_used = time.time()

    def ws_crypto(self, wsid: bytes, client: bool) -> _WSCrypto:
        c2s, s2c = _ws_keys(self.master, self.sid, wsid)
        return _WSCrypto(c2s, s2c) if client else _WSCrypto(s2c, c2s)


class ClientMux(_Mux):
    def __init__(self, *a):
        super().__init__(*a)
        self._aead = AESGCM(self._c2s)
        self._lock, self._ctr = threading.Lock(), 0

    def seal_request(self, plain: bytes) -> tuple[bytes, int]:
        with self._lock:
            ctr, self._ctr = self._ctr, self._ctr + 1
        if ctr >= 2**32:
            raise QPCError("session exhausted")
        cb = ctr.to_bytes(8, "big")
        return self.sid + cb + b"R" + self._aead.encrypt(
            _req_nonce(ctr), plain, b"reqR" + self.sid + cb), ctr

    def next_ctr(self) -> int:
        with self._lock:
            ctr, self._ctr = self._ctr, self._ctr + 1
        if ctr >= 2**32:
            raise QPCError("session exhausted")
        return ctr

    def upload_writer(self, ctr: int) -> FrameWriter:
        return FrameWriter(self._c2s, self.sid, ctr, b"up")

    def reader(self, ctr: int) -> FrameReader:
        return FrameReader(self._s2c, self.sid, ctr)

    def stale(self, max_age: float = 3000) -> bool:
        return time.time() - self.created > max_age or self._ctr > 2**31


class ServerMux(_Mux):
    def __init__(self, *a):
        super().__init__(*a)
        self._aead = AESGCM(self._c2s)
        self._max, self._seen = -1, set()

    def precheck(self, ctr: int) -> None:
        if ctr + WINDOW <= self._max or ctr in self._seen:
            raise ReplayError("request replayed or too old")

    def commit(self, ctr: int) -> None:
        """Mark a counter used. Call only after something under it authenticated."""
        self.precheck(ctr)
        self._seen.add(ctr)
        if ctr > self._max:
            self._max = ctr
            if len(self._seen) > 2 * WINDOW:
                self._seen = {c for c in self._seen if c + WINDOW > self._max}
        self.last_used = time.time()

    def open_request(self, blob: bytes) -> tuple[int, bytes]:
        """Single-record request (mode R)."""
        if len(blob) < HDR_LEN + 16 or blob[:SID_LEN] != self.sid or blob[SID_LEN + 8:HDR_LEN] != b"R":
            raise VerificationError("bad request record")
        cb = blob[SID_LEN:SID_LEN + 8]
        ctr = int.from_bytes(cb, "big")
        self.precheck(ctr)
        try:
            pt = self._aead.decrypt(_req_nonce(ctr), blob[HDR_LEN:], b"reqR" + self.sid + cb)
        except Exception as e:
            raise VerificationError("request failed authentication") from e
        self.commit(ctr)
        return ctr, pt

    def upload_reader(self, ctr: int) -> FrameReader:
        return FrameReader(self._c2s, self.sid, ctr, b"up")

    def writer(self, ctr: int) -> FrameWriter:
        return FrameWriter(self._s2c, self.sid, ctr)


def new_sid() -> bytes:
    return os.urandom(SID_LEN)
