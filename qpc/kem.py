"""Hybrid KEM: X25519 + ML-KEM-768 (FIPS 203).

The session secret stays safe if EITHER primitive survives (classical
today, lattice against quantum). Combiner binds both public inputs and
both ciphertexts into the HKDF `info`, in the style of X-Wing.
"""
from __future__ import annotations

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from . import backend

SUITE = b"QPC-HYBRID-X25519-MLKEM768-v1"
X_LEN, KPK_LEN, KSK_LEN, KCT_LEN = 32, 1184, 2400, 1088
PK_LEN = X_LEN + KPK_LEN
CT_LEN = X_LEN + KCT_LEN
SK_LEN = X_LEN + KSK_LEN + PK_LEN  # secret blob embeds the public key

_RAW = dict(encoding=serialization.Encoding.Raw)


def _x_pub(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _x_priv_bytes(priv: X25519PrivateKey) -> bytes:
    return priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())


def _combine(ss_k: bytes, ss_x: bytes, pk: bytes, ct: bytes, context: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=None,
                info=SUITE + len(context).to_bytes(4, "big") + context + pk + ct
                ).derive(ss_k + ss_x)


def keygen() -> tuple[bytes, bytes]:
    """Return (public_key, secret_key) as opaque byte strings."""
    xp = X25519PrivateKey.generate()
    k_pk, k_sk = backend.active.kem_keygen()
    pk = _x_pub(xp) + k_pk
    return pk, _x_priv_bytes(xp) + k_sk + pk


def encaps(pk: bytes, context: bytes = b"") -> tuple[bytes, bytes]:
    """Return (ciphertext, 32-byte shared secret)."""
    if len(pk) != PK_LEN:
        raise ValueError("bad KEM public key length")
    eph = X25519PrivateKey.generate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(pk[:X_LEN]))
    k_ct, ss_k = backend.active.kem_encaps(pk[X_LEN:])
    ct = _x_pub(eph) + k_ct
    return ct, _combine(ss_k, ss_x, pk, ct, context)


def decaps(sk: bytes, ct: bytes, context: bytes = b"") -> bytes:
    if len(sk) != SK_LEN or len(ct) != CT_LEN:
        raise ValueError("bad KEM key/ciphertext length")
    x_sk = X25519PrivateKey.from_private_bytes(sk[:X_LEN])
    k_sk = sk[X_LEN:X_LEN + KSK_LEN]
    pk = sk[X_LEN + KSK_LEN:]
    ss_x = x_sk.exchange(X25519PublicKey.from_public_bytes(ct[:X_LEN]))
    ss_k = backend.active.kem_decaps(k_sk, ct[X_LEN:])  # implicit rejection on tamper
    return _combine(ss_k, ss_x, pk, ct, context)
