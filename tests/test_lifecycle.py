import json
import time

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from qpc import (Agent, AuditLog, Identity, KeyChanged, RevokedPeer, TrustStore,
                 UntrustedPeer, VerificationError, lifecycle)
from qpc.http import SecureHTTPClient


async def who(r):
    return JSONResponse({"peer": r.headers["x-qpc-peer"]})

APP = Starlette(routes=[Route("/{p:path}", who, methods=["GET", "POST"])])


def pair(tmp_path, strict=True):
    a = Agent("srv", directory=str(tmp_path / "s"), strict=strict)
    b = Agent("cli", directory=str(tmp_path / "c"))
    a.add_peer("cli", b.card); b.add_peer("srv", a.card)
    return a, b


# ------------------------------------------------------------------ revocation
def test_revocation_certificate_roundtrip_and_forgery(tmp_path):
    srv, cli = pair(tmp_path)
    cert = cli.revocation_certificate("laptop stolen")
    pub, reason, _ = lifecycle.verify_revocation(cert)
    assert pub.fingerprint == cli.fingerprint and reason == "laptop stolen"
    bad = bytearray(cert); bad[-5] ^= 1
    with pytest.raises(VerificationError):
        lifecycle.verify_revocation(bytes(bad))
    # attacker can't revoke somebody else's key: the certificate must be signed by that key
    evil = Identity.generate()
    forged = lifecycle.make_revocation(evil, "x").replace(evil.public.to_bytes(), cli.identity.public.to_bytes())
    with pytest.raises(VerificationError):
        lifecycle.verify_revocation(forged)
    srv.apply(cert)
    with pytest.raises(RevokedPeer):
        srv.trust.check(cli.identity.public, "cli")


def test_revoked_peer_loses_live_session_and_cannot_return(live, agents):
    srv, cli = agents
    L = live(APP)
    c = SecureHTTPClient(L.url, cli, server="srv")
    assert c.get("/x").status == 200
    assert L.mw.revoke(cli.fingerprint, "stolen") == 1
    with pytest.raises(VerificationError):      # old session gone; fresh handshake refused
        c.get("/x")
    with pytest.raises(VerificationError):
        SecureHTTPClient(L.url, cli, server="srv").get("/x")


def test_blocklist_for_anonymous_server_survives_restart(tmp_path):
    from qpc.asgi import QPCMiddleware
    srv = Agent("pub", directory=str(tmp_path / "s"))
    mw = QPCMiddleware(APP, srv, allow_unknown_clients=True)
    bad = Identity.generate()
    mw._trust.revoke(bad.fingerprint, "abuse", bad.public)
    mw2 = QPCMiddleware(APP, Agent("pub", directory=str(tmp_path / "s")), allow_unknown_clients=True)
    with pytest.raises(RevokedPeer):
        mw2._trust.check(bad.public)


def test_client_refuses_revoked_server(live, agents):
    srv, cli = agents
    L = live(APP)
    c = SecureHTTPClient(L.url, cli, server="srv")
    c.get("/x")
    cli.revoke_peer("srv", "server key leaked")
    with pytest.raises(RevokedPeer):
        c.get("/x")


# ------------------------------------------------------------------ rotation
def test_rotation_moves_pin_and_old_key_dies(tmp_path):
    srv, cli = pair(tmp_path)
    old_fp = cli.fingerprint
    stmt = cli.rotate(grace_seconds=0)
    assert cli.fingerprint != old_fp
    assert (tmp_path / "c" / "retired").exists()
    srv.apply(stmt)
    srv.trust.check(cli.identity.public, "cli")           # new key accepted under the same name
    with pytest.raises(RevokedPeer):
        srv.trust.check(Identity.load(tmp_path / "c" / "retired" / f"{old_fp[:16]}.key").public, "cli")


def test_rotation_grace_window(tmp_path):
    srv, cli = pair(tmp_path)
    old_pub = cli.identity.public
    srv.apply(cli.rotate(grace_seconds=1))
    srv.trust.check(old_pub, "cli"); srv.trust.check(cli.identity.public, "cli")  # both fine
    time.sleep(1.3)
    with pytest.raises(RevokedPeer):
        srv.trust.check(old_pub, "cli")
    srv.trust.check(cli.identity.public, "cli")


def test_rotation_requires_both_signatures_and_known_old_key(tmp_path):
    srv, cli = pair(tmp_path)
    thief, new = Identity.generate(), Identity.generate()
    # thief signs with her own key pretending to be "old = cli"
    body_old = cli.identity
    stmt = lifecycle.make_rotation(thief, new)
    forged = stmt.replace(thief.public.to_bytes(), body_old.public.to_bytes())
    with pytest.raises(VerificationError):
        lifecycle.verify_rotation(forged)
    # valid statement but from a key the server never pinned
    stranger = Identity.generate()
    with pytest.raises(UntrustedPeer):
        srv.trust.apply(lifecycle.make_rotation(stranger, Identity.generate()))


def test_old_rotation_cannot_roll_names_back(tmp_path):
    srv, cli = pair(tmp_path)
    k0 = cli.identity
    s1 = cli.rotate(grace_seconds=3600); k1 = cli.identity
    s2 = cli.rotate(grace_seconds=3600); k2 = cli.identity
    srv.apply(s1); srv.apply(s2)
    srv.apply(s1)  # attacker replays the first statement
    assert srv.trust.get("cli").fingerprint == k2.public.fingerprint
    srv.trust.check(k2.public, "cli")
    with pytest.raises(KeyChanged):                 # an unrelated key still cannot claim the name
        srv.trust.check(Identity.generate().public, "cli")


def test_revoked_key_cannot_be_repinned_or_resurrected_by_rotation(tmp_path):
    srv, cli = pair(tmp_path)
    doomed = Identity.generate()
    srv.trust.revoke(doomed.public, "known bad", doomed.public)
    with pytest.raises(RevokedPeer):
        srv.trust.pin(doomed.public, "again")
    msg = srv.trust.apply(lifecycle.make_rotation(cli.identity, doomed))   # rotate INTO a revoked key
    assert "ignoring" in msg
    srv.trust.check(cli.identity.public, "cli")                            # old key untouched


def test_rotation_session_continuity_over_the_wire(live, agents, tmp_path):
    srv, cli = agents
    L = live(APP)
    c = SecureHTTPClient(L.url, cli, server="srv")
    fp1 = c.get("/x").json()["peer"]
    srv.apply(cli.rotate(grace_seconds=0))
    L.mw.revoke(fp1, "rotated")                      # drop the live session of the retired key
    c2 = SecureHTTPClient(L.url, cli, server="srv")
    assert c2.get("/x").json()["peer"] == cli.fingerprint != fp1


# ------------------------------------------------------------------ audit log
def test_audit_log_records_without_leaking_and_detects_tampering(live, agents, tmp_path):
    srv, cli = agents
    log = AuditLog(tmp_path / "audit.jsonl", key=b"k" * 32)
    L = live(APP, audit=log)
    c = SecureHTTPClient(L.url, cli, server="srv")
    c.get("/who?token=SUPERSECRET")
    c.request("POST", "/x", json_body={"password": "hunter2"})
    with pytest.raises(VerificationError):
        c.request("GET", "/a\r\nforged: line")
    text = (tmp_path / "audit.jsonl").read_text()
    events = [json.loads(l)["e"]["event"] for l in text.splitlines()]
    assert {"hello.ok", "request", "request.rejected"} <= set(events)
    assert "SUPERSECRET" not in text and "hunter2" not in text    # no query strings or bodies
    assert text.count("\n") == len(text.splitlines())             # injected CR/LF cannot forge lines
    ok, n, err = AuditLog.verify(tmp_path / "audit.jsonl", b"k" * 32)
    assert ok and n == len(events)
    lines = text.splitlines()
    for mutate in (lambda ls: [ls[0].replace("hello.ok", "hello.xx")] + ls[1:],   # edit
                   lambda ls: ls[:1] + ls[2:],                                      # delete
                   lambda ls: [ls[1], ls[0]] + ls[2:]):                             # reorder
        f = tmp_path / "t.jsonl"; f.write_text("\n".join(mutate(lines)) + "\n")
        assert not AuditLog.verify(f, b"k" * 32)[0]
    assert not AuditLog.verify(tmp_path / "audit.jsonl", b"wrong-key")[0]          # HMAC needs the key
    trunc = tmp_path / "trunc.jsonl"; trunc.write_text("\n".join(lines[:-1]) + "\n")
    assert AuditLog.verify(trunc, b"k" * 32)[0]                                    # chain alone can't see it...
    assert not AuditLog.verify(trunc, b"k" * 32, expect_last=log.anchor())[0]      # ...the anchor does


def test_audit_log_resumes_and_refuses_corrupt_file(tmp_path):
    p = tmp_path / "a.jsonl"
    a = AuditLog(p); a.log("x", n=1); a.log("y", n=2); a.close()
    b = AuditLog(p); b.log("z"); b.close()
    assert AuditLog.verify(p) == (True, 3, "")
    p.write_text(p.read_text().replace('"x"', '"q"'))
    with pytest.raises(ValueError):
        AuditLog(p)


def test_trust_events_are_audited(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    srv = Agent("s", directory=str(tmp_path / "s"), strict=True, audit=log)
    cli = Agent("c", directory=str(tmp_path / "c"))
    srv.add_peer("c", cli.card); srv.apply(cli.revocation_certificate())
    ev = [json.loads(l)["e"]["event"] for l in (tmp_path / "a.jsonl").read_text().splitlines()]
    assert ev == ["trust.pin", "trust.revoke"]
