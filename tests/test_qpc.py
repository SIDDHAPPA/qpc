import asyncio
import time

import pytest

from qpc import (Agent, Identity, KeyChanged, ReplayError, TrustStore,
                 UntrustedPeer, VerificationError, envelope, kem, sig)
from qpc._wire import WireError, pack, unpack
from qpc.channel import ClientHandshake, server_accept


@pytest.fixture(scope="module")
def pair(tmp_path_factory):
    d = tmp_path_factory.mktemp("q")
    a, b = Agent("a", directory=str(d / "a")), Agent("b", directory=str(d / "b"))
    a.add_peer("b", b.card); b.add_peer("a", a.card)
    return a, b


def test_kem_roundtrip_and_binding():
    pk, sk = kem.keygen()
    ct, ss = kem.encaps(pk, b"ctx")
    assert kem.decaps(sk, ct, b"ctx") == ss
    assert kem.decaps(sk, ct, b"other") != ss
    bad = bytearray(ct); bad[-1] ^= 1
    assert kem.decaps(sk, bytes(bad), b"ctx") != ss
    bad = bytearray(ct); bad[0] ^= 1  # classical half tampered
    assert kem.decaps(sk, bytes(bad), b"ctx") != ss


def test_sig_requires_both_halves():
    pk, sk = sig.keygen()
    s = sig.sign(sk, b"m", b"c")
    assert sig.verify(pk, b"m", s, b"c")
    assert not sig.verify(pk, b"m2", s, b"c")
    assert not sig.verify(pk, b"m", s, b"other-context")
    for i in (0, 100):  # flip a byte in Ed25519 half, then ML-DSA half
        t = bytearray(s); t[i if i == 0 else sig.ED_SIG + i] ^= 1
        assert not sig.verify(pk, b"m", bytes(t), b"c")
    assert not sig.verify(pk, b"m", s[:-1], b"c")


def test_wire_strict():
    assert unpack(pack(b"a", b"bc"), 2) == [b"a", b"bc"]
    for bad in (b"", pack(b"a") + b"x", b"\xff\xff\xff\xff"):
        with pytest.raises(WireError):
            unpack(bad, 1)


def test_envelope_roundtrip(pair):
    a, b = pair
    m = b.open(a.seal("b", {"x": [1, 2]}))
    assert m.json() == {"x": [1, 2]} and m.sender.fingerprint == a.fingerprint


def test_envelope_tamper_wrong_recipient_replay(pair, tmp_path):
    a, b = pair
    blob = a.seal("b", "hi")
    t = bytearray(blob); t[len(t) // 2] ^= 1
    with pytest.raises(VerificationError):
        b.open(bytes(t))
    c = Agent("c", directory=str(tmp_path))
    with pytest.raises(VerificationError):
        c.open(blob)
    assert b.open(blob).text() == "hi"
    with pytest.raises(ReplayError):
        b.open(blob)


def test_envelope_expiry(pair):
    a, b = pair
    with pytest.raises(VerificationError):
        b.open(a.seal("b", "late", ttl=-120))


def test_strict_rejects_unknown_sender(pair, tmp_path):
    a, _ = pair
    s = Agent("s", directory=str(tmp_path), strict=True)
    with pytest.raises(UntrustedPeer):
        s.open(envelope.seal(a.identity, s.identity.public, b"x"))


def test_key_change_detected(tmp_path):
    ts = TrustStore(tmp_path / "t.json")
    one, two = Identity.generate().public, Identity.generate().public
    ts.check(one, "svc")
    ts2 = TrustStore(tmp_path / "t.json")  # persisted
    with pytest.raises(KeyChanged):
        ts2.check(two, "svc")


def test_identity_save_load(tmp_path):
    i = Identity.generate()
    i.save(tmp_path / "k", "pw")
    assert Identity.load(tmp_path / "k", "pw").fingerprint == i.fingerprint
    with pytest.raises(Exception):
        Identity.load(tmp_path / "k", "nope")
    assert (tmp_path / "k").stat().st_mode & 0o777 == 0o600


def test_channel_handshake_and_records():
    c, s = Identity.generate(), Identity.generate()
    ct, st = TrustStore(), TrustStore()
    hs = ClientHandshake(c, ct, "srv", s.public)
    reply, srv = server_accept(s, st, hs.hello())
    cli = hs.finish(reply)
    r = cli.seal(b"hello")
    assert srv.open(r) == b"hello"
    with pytest.raises(VerificationError):
        srv.open(r)  # replay
    assert cli.open(srv.seal(b"back")) == b"back"


def test_channel_rejects_wrong_server_and_tamper():
    c, s, evil = (Identity.generate() for _ in range(3))
    hs = ClientHandshake(c, TrustStore(), "srv", None)
    reply, _ = server_accept(evil, TrustStore(), hs.hello())  # MITM answers
    hs.expected = s.public  # client expected the real server
    with pytest.raises(UntrustedPeer):
        hs.finish(reply)
    hs = ClientHandshake(c, TrustStore(), None, None)
    h = bytearray(hs.hello()); h[200] ^= 1
    with pytest.raises(VerificationError):
        server_accept(s, TrustStore(), bytes(h))
    # hello meant for another server is refused
    hs = ClientHandshake(c, TrustStore(), None, s.public)
    with pytest.raises(VerificationError):
        server_accept(evil, TrustStore(), hs.hello())


def test_tcp_end_to_end(tmp_path):
    async def run():
        a, b = Agent("a", directory=str(tmp_path / "a")), Agent("b", directory=str(tmp_path / "b"), strict=True)
        a.add_peer("b", b.card); b.add_peer("a", a.card)

        async def echo(conn):
            await conn.send(b"echo:" + await conn.recv())
        srv = await b.serve(echo)
        port = srv.sockets[0].getsockname()[1]
        conn = await a.connect("127.0.0.1", port, server="b")
        await conn.send(b"ping")
        out = await conn.recv()
        assert conn.peer.fingerprint == b.fingerprint
        await conn.close(); srv.close(); await srv.wait_closed()
        return out
    assert asyncio.run(run()) == b"echo:ping"
