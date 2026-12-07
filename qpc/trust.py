"""Peer trust policy: pinned identities, optional trust-on-first-use (TOFU)."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .errors import KeyChanged, UntrustedPeer
from .identity import PublicIdentity, home


class TrustStore:
    """mode="tofu": unknown peers are accepted once and pinned by name.
    mode="strict": only explicitly pinned identities are accepted.
    mode="open": accepts any identity and records nothing (public servers).
    A name that later shows a different identity ALWAYS raises KeyChanged."""

    def __init__(self, path: str | Path | None = None, mode: str = "tofu"):
        if mode not in ("tofu", "strict", "open"):
            raise ValueError("mode must be 'tofu', 'strict' or 'open'")
        self.mode = mode
        self.path = Path(path) if path else None
        self._names: dict[str, str] = {}   # name -> fingerprint
        self._fps: dict[str, dict] = {}    # fingerprint -> {"card":..., "name":...}
        if self.path and self.path.exists():
            d = json.loads(self.path.read_text())
            self._names, self._fps = d["names"], d["fps"]

    @classmethod
    def default(cls, mode: str = "tofu") -> "TrustStore":
        return cls(home() / "trust.json", mode)

    def _save(self):
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"names": self._names, "fps": self._fps}, f, indent=1)
        os.replace(tmp, self.path)

    def pin(self, pub: PublicIdentity, name: str | None = None) -> None:
        fp = pub.fingerprint
        if name:
            old = self._names.get(name)
            if old and old != fp:
                raise KeyChanged(f"{name!r} already pinned to a different identity")
            self._names[name] = fp
        self._fps[fp] = {"card": pub.to_card(), "name": name, "added": int(time.time())}
        self._save()

    def get(self, name_or_fp: str) -> PublicIdentity | None:
        fp = self._names.get(name_or_fp, name_or_fp)
        rec = self._fps.get(fp)
        return PublicIdentity.from_card(rec["card"]) if rec else None

    def is_pinned(self, pub: PublicIdentity) -> bool:
        return pub.fingerprint in self._fps

    def check(self, pub: PublicIdentity, name: str | None = None) -> None:
        if self.mode == "open":  # accept anyone, remember nothing (no unbounded growth)
            return
        fp = pub.fingerprint
        if name and name in self._names and self._names[name] != fp:
            raise KeyChanged(f"identity for {name!r} changed: possible impersonation")
        if fp in self._fps:
            return
        if self.mode == "strict":
            raise UntrustedPeer(f"identity {fp[:16]}… is not pinned")
        self.pin(pub, name)
