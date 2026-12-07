"""Tamper-evident audit log: append-only JSON lines, hash-chained (HMAC'd when a key is given).

Never logs bodies, headers, query strings or key material: only who/what/when/outcome.
Editing or deleting a line in the middle breaks the chain. Truncating the tail is only
detectable if you keep `anchor()` somewhere else (pass it to `verify(..., expect_last=)`)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _clean(v):
    if isinstance(v, str):
        return "".join(c if c.isprintable() else "?" for c in v)[:256]
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    return _clean(str(v))


class AuditLog:
    def __init__(self, path: str | Path, key: bytes | None = None):
        self.path, self._key, self._lock = Path(path), key, threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._last = 0, GENESIS
        if self.path.exists():
            ok, n, last, err = self._scan(self.path, key)
            if not ok:
                raise ValueError(f"audit log failed verification: {err}")
            self._seq, self._last = n, last
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._f = os.fdopen(fd, "a", encoding="utf-8")

    @staticmethod
    def _digest(key, prev: str, payload: str) -> str:
        if key:
            return hmac.new(key, (prev + payload).encode(), hashlib.sha256).hexdigest()
        return hashlib.sha256((prev + payload).encode()).hexdigest()

    def log(self, event: str, **fields) -> None:
        with self._lock:
            entry = {"seq": self._seq + 1, "ts": round(time.time(), 3), "event": _clean(event),
                     **{k: _clean(v) for k, v in fields.items()}}
            payload = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            h = self._digest(self._key, self._last, payload)
            self._f.write(json.dumps({"e": entry, "prev": self._last, "h": h}, sort_keys=True) + "\n")
            self._f.flush()
            self._seq, self._last = entry["seq"], h

    def anchor(self) -> str:
        """Latest chain hash. Store it elsewhere (another host, a ticket) to detect tail truncation."""
        return self._last

    @staticmethod
    def _scan(path, key):
        prev, n = GENESIS, 0
        for i, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
            try:
                rec = json.loads(line)
                e, p, h = rec["e"], rec["prev"], rec["h"]
            except Exception:  # noqa: BLE001
                return False, n, prev, f"line {i}: unparseable"
            payload = json.dumps(e, sort_keys=True, separators=(",", ":"))
            if p != prev or e.get("seq") != n + 1 or not hmac.compare_digest(
                    h, AuditLog._digest(key, prev, payload)):
                return False, n, prev, f"line {i}: chain broken (entry edited, removed or reordered)"
            prev, n = h, n + 1
        return True, n, prev, ""

    @staticmethod
    def verify(path, key: bytes | None = None, expect_last: str | None = None) -> tuple[bool, int, str]:
        ok, n, last, err = AuditLog._scan(path, key)
        if ok and expect_last and last != expect_last:
            return False, n, "tail truncated or extended vs anchor"
        return ok, n, err

    def close(self):
        self._f.close()
