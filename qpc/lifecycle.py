"""Signed key-lifecycle statements.

* Revocation certificate: signed by the key it kills. Create it right after key
  generation and keep it OFFLINE; if the key is ever stolen, publish it.
* Rotation statement: signed by BOTH the old and the new key, so peers who pinned the
  old key can move to the new one without any out-of-band step."""
from __future__ import annotations

import time

from . import sig
from ._wire import pack, unpack
from .errors import QPCError, VerificationError
from .identity import Identity, PublicIdentity

REV_CTX, ROT_CTX = b"qpc-revocation-v1", b"qpc-rotation-v1"


def kind(blob: bytes) -> str:
    """Cheap type sniff (the signature is verified later by verify_*)."""
    try:
        body = blob[4:4 + int.from_bytes(blob[:4], "big")]
        magic = body[4:4 + int.from_bytes(body[:4], "big")]
    except Exception as e:  # noqa: BLE001
        raise VerificationError("malformed statement") from e
    return {b"QPCREV1": "revocation", b"QPCROT1": "rotation"}.get(magic, "unknown")


def make_revocation(ident: Identity, reason: str = "key compromised") -> bytes:
    body = pack(b"QPCREV1", ident.public.to_bytes(), reason.encode()[:200],
                int(time.time()).to_bytes(8, "big"))
    return pack(body, ident.sign(body, REV_CTX))


def verify_revocation(blob: bytes) -> tuple[PublicIdentity, str, int]:
    try:
        body, signature = unpack(blob, 2)
        magic, pub_b, reason, ts = unpack(body, 4)
        pub = PublicIdentity.from_bytes(pub_b)
    except Exception as e:  # noqa: BLE001
        raise VerificationError("malformed revocation") from e
    if magic != b"QPCREV1" or not sig.verify(pub.sig_pk, body, signature, REV_CTX):
        raise VerificationError("bad revocation signature")
    return pub, reason.decode(errors="replace"), int.from_bytes(ts, "big")


def make_rotation(old: Identity, new: Identity, grace_seconds: int = 7 * 86400) -> bytes:
    body = pack(b"QPCROT1", old.public.to_bytes(), new.public.to_bytes(),
                int(time.time()).to_bytes(8, "big"), int(grace_seconds).to_bytes(8, "big"))
    return pack(body, old.sign(body, ROT_CTX), new.sign(body, ROT_CTX))


def verify_rotation(blob: bytes) -> tuple[PublicIdentity, PublicIdentity, int, int]:
    try:
        body, s_old, s_new = unpack(blob, 3)
        magic, ob, nb, ts, grace = unpack(body, 5)
        old, new = PublicIdentity.from_bytes(ob), PublicIdentity.from_bytes(nb)
    except Exception as e:  # noqa: BLE001
        raise VerificationError("malformed rotation") from e
    if magic != b"QPCROT1":
        raise VerificationError("not a rotation statement")
    if not (sig.verify(old.sig_pk, body, s_old, ROT_CTX) and sig.verify(new.sig_pk, body, s_new, ROT_CTX)):
        raise VerificationError("bad rotation signature (both keys must sign)")
    if old.fingerprint == new.fingerprint:
        raise QPCError("rotation to the same key")
    return old, new, int.from_bytes(ts, "big"), int.from_bytes(grace, "big")
