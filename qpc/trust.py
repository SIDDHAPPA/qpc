"""Peer trust policy: pinned identities, optional trust-on-first-use (TOFU),
revocation, key rotation and expiry."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .errors import KeyChanged, RevokedPeer, UntrustedPeer
from .identity import PublicIdentity, home


class TrustStore:
    """mode="tofu": unknown peers are accepted once and pinned by name.
    mode="strict": only explicitly pinned identities are accepted.
    mode="open": accepts any identity and records nothing (public servers).
    A name that later shows a different identity ALWAYS raises KeyChanged.
    Revoked / expired identities are rejected in EVERY mode."""

    def __init__(self, path: str | Path | None = None, mode: str = "tofu", audit=None):
        if mode not in ("tofu", "strict", "open"):
            raise ValueError("mode must be 'tofu', 'strict' or 'open'")
        self.mode, self.audit = mode, audit
        self.path = Path(path) if path else None
        self._names: dict[str, str] = {}   # name -> fingerprint
        self._fps: dict[str, dict] = {}    # fp -> {"card","name","added","expires","revoked"}
        if self.path and self.path.exists():
            d = json.loads(self.path.read_text())
            self._names, self._fps = d["names"], d["fps"]

    @classmethod
    def default(cls, mode: str = "tofu") -> "TrustStore":
        return cls(home() / "trust.json", mode)

    def _log(self, event: str, **kw):
        if self.audit:
            self.audit.log(event, **kw)

    def _save(self):
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"names": self._names, "fps": self._fps}, f, indent=1)
        os.replace(tmp, self.path)

    # ---- state queries ---------------------------------------------------
    def status(self, fp: str) -> str | None:
        """None if fine/unknown, else why the identity must be refused."""
        rec = self._fps.get(fp)
        if not rec:
            return None
        if rec.get("revoked"):
            return f"revoked: {rec['revoked']}"
        if rec.get("expires") and time.time() > rec["expires"]:
            return "expired (key was rotated out)"
        return None

    def is_revoked(self, pub: PublicIdentity | str) -> bool:
        return self.status(pub if isinstance(pub, str) else pub.fingerprint) is not None

    def is_pinned(self, pub: PublicIdentity) -> bool:
        return pub.fingerprint in self._fps and self.status(pub.fingerprint) is None

    # ---- mutation --------------------------------------------------------
    def pin(self, pub: PublicIdentity, name: str | None = None, expires: float | None = None) -> None:
        fp = pub.fingerprint
        if self._fps.get(fp, {}).get("revoked"):
            raise RevokedPeer("cannot pin a revoked identity")
        if name:
            old = self._names.get(name)
            if old and old != fp:
                raise KeyChanged(f"{name!r} already pinned to a different identity")
            self._names[name] = fp
        rec = self._fps.get(fp, {})
        self._fps[fp] = {"card": pub.to_card(), "name": name or rec.get("name"),
                         "added": rec.get("added", int(time.time())),
                         "expires": expires if expires is not None else rec.get("expires"),
                         "revoked": rec.get("revoked")}
        self._save()
        self._log("trust.pin", fp=fp, name=name or "")

    def revoke(self, name_or_fp: str | PublicIdentity, reason: str = "revoked",
               pub: PublicIdentity | None = None) -> str:
        """Permanently refuse an identity. Works even for identities never pinned
        (blocklist), when `pub` or a pinned record supplies the key."""
        if isinstance(name_or_fp, PublicIdentity):
            pub, name_or_fp = name_or_fp, name_or_fp.fingerprint
        fp = self._names.get(name_or_fp, name_or_fp)
        rec = self._fps.get(fp)
        if rec is None:
            if pub is None:
                raise KeyError(f"unknown identity {name_or_fp!r}")
            rec = self._fps[fp] = {"card": pub.to_card(), "name": None,
                                   "added": int(time.time()), "expires": None, "revoked": None}
        rec["revoked"] = reason[:200]
        self._save()
        self._log("trust.revoke", fp=fp, reason=reason[:200])
        return fp

    def get(self, name_or_fp: str) -> PublicIdentity | None:
        fp = self._names.get(name_or_fp, name_or_fp)
        rec = self._fps.get(fp)
        return PublicIdentity.from_card(rec["card"]) if rec else None

    def check(self, pub: PublicIdentity, name: str | None = None) -> None:
        fp = pub.fingerprint
        why = self.status(fp)
        if why:
            self._log("trust.refused", fp=fp, why=why)
            raise RevokedPeer(f"identity {fp[:16]}… is {why}")
        if self.mode == "open":  # accept anyone, remember nothing (no unbounded growth)
            return
        if fp in self._fps:
            return  # a pinned, valid key (incl. a rotated-out key still inside its grace window)
        if name and name in self._names and self._names[name] != fp:
            raise KeyChanged(f"identity for {name!r} changed: possible impersonation")
        if self.mode == "strict":
            raise UntrustedPeer(f"identity {fp[:16]}… is not pinned")
        self.pin(pub, name)

    # ---- signed lifecycle statements (see qpc.lifecycle) ------------------
    def apply(self, blob: bytes) -> str:
        """Apply a revocation certificate or a rotation statement. Returns a summary."""
        from . import lifecycle
        kind = lifecycle.kind(blob)
        if kind == "revocation":
            pub, reason, _ts = lifecycle.verify_revocation(blob)
            fp = self.revoke(pub, f"self-revoked: {reason}", pub)
            return f"revoked {fp[:16]}…"
        if kind == "rotation":
            old, new, ts, grace = lifecycle.verify_rotation(blob)
            ofp, nfp = old.fingerprint, new.fingerprint
            if ofp not in self._fps:
                raise UntrustedPeer("rotation statement from an identity we never pinned")
            if self._fps.get(nfp, {}).get("revoked"):
                return "new key already revoked; ignoring stale statement"
            # only move names that STILL point at the old key (blocks rollback of a newer rotation)
            names = [n for n, f in self._names.items() if f == ofp]
            for n in names:
                self._names[n] = nfp
            expires = time.time() + grace if grace > 0 else None
            self._fps[nfp] = {"card": new.to_card(), "name": names[0] if names else None,
                              "added": int(time.time()), "expires": None, "revoked": None}
            if expires:
                self._fps[ofp]["expires"] = min(self._fps[ofp].get("expires") or expires, expires)
            else:
                self._fps[ofp]["revoked"] = "rotated"
            self._save()
            self._log("trust.rotate", old=ofp, new=nfp, grace=grace)
            return f"rotated {ofp[:16]}… -> {nfp[:16]}… (old key valid {int(grace)}s)"
        raise ValueError("unknown statement")
