"""Long-term identities: a hybrid KEM keypair + a hybrid signing keypair."""
from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import kem, sig
from ._wire import pack, unpack
from .errors import QPCError

CARD_PREFIX = "qpc1:"


def home() -> Path:
    return Path(os.environ.get("QPC_HOME", Path.home() / ".qpc"))


@dataclass(frozen=True)
class PublicIdentity:
    kem_pk: bytes
    sig_pk: bytes

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(b"qpc-id-v1" + self.kem_pk + self.sig_pk).hexdigest()

    def to_bytes(self) -> bytes:
        return pack(b"QPCID1", self.kem_pk, self.sig_pk)

    @classmethod
    def from_bytes(cls, data: bytes) -> "PublicIdentity":
        magic, k, s = unpack(data, 3)
        if magic != b"QPCID1" or len(k) != kem.PK_LEN or len(s) != sig.PK_LEN:
            raise QPCError("malformed public identity")
        return cls(k, s)

    def to_card(self) -> str:
        """Shareable text form of the public identity."""
        return CARD_PREFIX + base64.urlsafe_b64encode(self.to_bytes()).decode()

    @classmethod
    def from_card(cls, card: str) -> "PublicIdentity":
        card = card.strip()
        if not card.startswith(CARD_PREFIX):
            raise QPCError("not a qpc card")
        return cls.from_bytes(base64.urlsafe_b64decode(card[len(CARD_PREFIX):]))


class Identity:
    def __init__(self, kem_pk, kem_sk, sig_pk, sig_sk):
        self.public = PublicIdentity(kem_pk, sig_pk)
        self._kem_sk, self._sig_sk = kem_sk, sig_sk

    @classmethod
    def generate(cls) -> "Identity":
        kp, ks = kem.keygen()
        sp, ss = sig.keygen()
        return cls(kp, ks, sp, ss)

    @property
    def fingerprint(self) -> str:
        return self.public.fingerprint

    def sign(self, msg: bytes, context: bytes) -> bytes:
        return sig.sign(self._sig_sk, msg, context)

    def decaps(self, ct: bytes, context: bytes = b"") -> bytes:
        return kem.decaps(self._kem_sk, ct, context)

    # ---- persistence -------------------------------------------------
    def _blob(self) -> bytes:
        return pack(b"QPCSK1", self.public.kem_pk, self._kem_sk,
                    self.public.sig_pk, self._sig_sk)

    def save(self, path: str | Path, passphrase: str | None = None) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        blob = self._blob()
        if passphrase:
            salt, nonce = os.urandom(16), os.urandom(12)
            key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())
            data = b"\x01" + salt + nonce + AESGCM(key).encrypt(nonce, blob, b"qpc-key-file")
        else:
            data = b"\x00" + blob
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(path, 0o600)

    @classmethod
    def load(cls, path: str | Path, passphrase: str | None = None) -> "Identity":
        data = Path(path).read_bytes()
        if data[:1] == b"\x01":
            if not passphrase:
                raise QPCError("identity is passphrase-protected")
            salt, nonce, ct = data[1:17], data[17:29], data[29:]
            key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())
            try:
                blob = AESGCM(key).decrypt(nonce, ct, b"qpc-key-file")
            except Exception as e:
                raise QPCError("wrong passphrase or corrupt key file") from e
        elif data[:1] == b"\x00":
            blob = data[1:]
        else:
            raise QPCError("unrecognised key file")
        magic, kp, ks, sp, ss = unpack(blob, 5)
        if magic != b"QPCSK1":
            raise QPCError("unrecognised key file")
        return cls(kp, ks, sp, ss)

    @classmethod
    def load_or_create(cls, name: str = "default", passphrase: str | None = None,
                       directory: str | Path | None = None) -> "Identity":
        path = Path(directory or home()) / f"{name}.key"
        if path.exists():
            return cls.load(path, passphrase)
        ident = cls.generate()
        ident.save(path, passphrase)
        return ident
