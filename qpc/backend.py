"""ML-KEM-768 / ML-DSA-65 provider: liboqs (fast, C) or pure Python fallback.

Selection: env QPC_BACKEND = auto (default) | oqs | python.
`auto` uses liboqs only if the shared library is already installed; we never
let liboqs-python try to download/compile anything behind your back.
"""
from __future__ import annotations

import ctypes.util
import os
from pathlib import Path


def _liboqs_present() -> bool:
    if os.environ.get("OQS_INSTALL_PATH"):
        return True
    if ctypes.util.find_library("oqs"):
        return True
    dirs = ["/opt/homebrew/lib", "/usr/local/lib", "/usr/lib", "/usr/lib64",
            "/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
            str(Path.home() / "_oqs" / "lib")]
    return any(Path(d, n).exists() for d in dirs
               for n in ("liboqs.dylib", "liboqs.so", "liboqs.dll"))


def _try_oqs():
    if not _liboqs_present():
        return None
    try:
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):  # liboqs-python prints a banner on import
            import oqs
        if ("ML-KEM-768" in oqs.get_enabled_kem_mechanisms()
                and "ML-DSA-65" in oqs.get_enabled_sig_mechanisms()):
            return oqs
    except Exception:
        pass
    return None


class _Python:
    name = "python"

    def __init__(self):
        from dilithium_py.ml_dsa import ML_DSA_65
        from kyber_py.ml_kem import ML_KEM_768
        self._k, self._d = ML_KEM_768, ML_DSA_65

    def kem_keygen(self): return self._k.keygen()
    def kem_encaps(self, pk): ss, ct = self._k.encaps(pk); return ct, ss
    def kem_decaps(self, sk, ct): return self._k.decaps(sk, ct)
    def sig_keygen(self): return self._d.keygen()
    def sig_sign(self, sk, m): return self._d.sign(sk, m)
    def sig_verify(self, pk, m, s): return bool(self._d.verify(pk, m, s))


class _Oqs:
    name = "liboqs"

    def __init__(self, oqs):
        self._o = oqs

    def kem_keygen(self):
        with self._o.KeyEncapsulation("ML-KEM-768") as k:
            pk = k.generate_keypair()
            return pk, k.export_secret_key()

    def kem_encaps(self, pk):
        with self._o.KeyEncapsulation("ML-KEM-768") as k:
            return k.encap_secret(pk)

    def kem_decaps(self, sk, ct):
        with self._o.KeyEncapsulation("ML-KEM-768", secret_key=sk) as k:
            return k.decap_secret(ct)

    def sig_keygen(self):
        with self._o.Signature("ML-DSA-65") as s:
            pk = s.generate_keypair()
            return pk, s.export_secret_key()

    def sig_sign(self, sk, m):
        with self._o.Signature("ML-DSA-65", secret_key=sk) as s:
            return s.sign(m)

    def sig_verify(self, pk, m, sg):
        with self._o.Signature("ML-DSA-65") as s:
            return bool(s.verify(m, sg, pk))


def load(choice: str | None = None):
    choice = (choice or os.environ.get("QPC_BACKEND", "auto")).lower()
    if choice not in ("auto", "oqs", "python"):
        raise ValueError("QPC_BACKEND must be auto, oqs or python")
    if choice in ("auto", "oqs"):
        oqs = _try_oqs()
        if oqs:
            return _Oqs(oqs)
        if choice == "oqs":
            raise RuntimeError("liboqs backend requested but liboqs/liboqs-python "
                               "is not installed (see README)")
    return _Python()


active = load()
python = _Python()  # always available; used by cross-compat tests
