import pytest

from qpc import backend

oqs = backend._try_oqs()
pytestmark = pytest.mark.skipif(oqs is None, reason="liboqs not installed")
O, P = (backend._Oqs(oqs) if oqs else None), backend.python


@pytest.mark.parametrize("a,b", [("O", "P"), ("P", "O")])
def test_kem_interop(a, b):
    A, B = {"O": O, "P": P}[a], {"O": O, "P": P}[b]
    pk, sk = A.kem_keygen()
    ct, ss = B.kem_encaps(pk)
    assert A.kem_decaps(sk, ct) == ss


@pytest.mark.parametrize("a,b", [("O", "P"), ("P", "O")])
def test_sig_interop(a, b):
    A, B = {"O": O, "P": P}[a], {"O": O, "P": P}[b]
    pk, sk = A.sig_keygen()
    s = A.sig_sign(sk, b"hello")
    assert B.sig_verify(pk, b"hello", s)
    assert not B.sig_verify(pk, b"hellO", s)
