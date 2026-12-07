"""Hybrid signatures: Ed25519 + ML-DSA-65 (FIPS 204). Both must verify."""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from . import backend

ED_PK, ED_SIG = 32, 64
DSA_PK, DSA_SK = 1952, 4032
PK_LEN = ED_PK + DSA_PK
SK_LEN = 32 + DSA_SK


def keygen() -> tuple[bytes, bytes]:
    ed = Ed25519PrivateKey.generate()
    ed_pk = ed.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ed_sk = ed.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())
    d_pk, d_sk = backend.active.sig_keygen()
    return ed_pk + d_pk, ed_sk + d_sk


def sign(sk: bytes, msg: bytes, context: bytes) -> bytes:
    """`context` provides domain separation between protocols."""
    if len(sk) != SK_LEN:
        raise ValueError("bad signing key length")
    m = len(context).to_bytes(2, "big") + context + msg
    ed_sig = Ed25519PrivateKey.from_private_bytes(sk[:32]).sign(m)
    d_sig = backend.active.sig_sign(sk[32:], m)
    return ed_sig + d_sig


def verify(pk: bytes, msg: bytes, sig: bytes, context: bytes) -> bool:
    if len(pk) != PK_LEN or len(sig) <= ED_SIG:
        return False
    m = len(context).to_bytes(2, "big") + context + msg
    try:
        Ed25519PublicKey.from_public_bytes(pk[:ED_PK]).verify(sig[:ED_SIG], m)
    except InvalidSignature:
        return False
    try:
        return bool(backend.active.sig_verify(pk[ED_PK:], m, sig[ED_SIG:]))
    except Exception:
        return False
