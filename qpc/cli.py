"""qpc command line: keygen, card, trust, seal/open, selftest."""
from __future__ import annotations

import argparse
import base64
import os
import sys

from .agent import Agent


def _agent(a) -> Agent:
    return Agent(a.name, strict=getattr(a, "strict", False))


def selftest() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        x, y = Agent("a", directory=d), Agent("b", directory=d)
        x.add_peer("b", y.card)
        y.add_peer("a", x.card)
        msg = y.open(x.seal("b", {"ping": 1}))
        assert msg.json() == {"ping": 1} and msg.sender.fingerprint == x.fingerprint
    from . import backend
    print(f"selftest ok: hybrid X25519+ML-KEM-768 / Ed25519+ML-DSA-65 (backend: {backend.active.name})")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="qpc")
    sub = p.add_subparsers(dest="cmd", required=True)
    for c, h in (("init", "create identity"), ("card", "print shareable public card")):
        s = sub.add_parser(c, help=h)
        s.add_argument("name", nargs="?", default="default")
    s = sub.add_parser("trust", help="pin a peer card")
    s.add_argument("peer"); s.add_argument("card"); s.add_argument("--as", dest="name", default="default")
    s = sub.add_parser("seal", help="encrypt stdin to a peer (base64 on stdout)")
    s.add_argument("peer"); s.add_argument("--as", dest="name", default="default")
    s = sub.add_parser("open", help="decrypt base64 stdin")
    s.add_argument("--as", dest="name", default="default")
    s.add_argument("--strict", action="store_true")
    s = sub.add_parser("rotate", help="new keys + a statement for peers (base64 on stdout)")
    s.add_argument("--as", dest="name", default="default"); s.add_argument("--grace-days", type=float, default=7)
    s = sub.add_parser("revoke-cert", help="make an offline revocation certificate for your key")
    s.add_argument("--as", dest="name", default="default"); s.add_argument("--reason", default="key compromised")
    s = sub.add_parser("revoke", help="refuse a peer (name or fingerprint)")
    s.add_argument("peer"); s.add_argument("--as", dest="name", default="default"); s.add_argument("--reason", default="revoked")
    s = sub.add_parser("apply", help="apply a peer's revocation certificate or rotation statement (base64 stdin)")
    s.add_argument("--as", dest="name", default="default")
    s = sub.add_parser("audit-verify", help="verify an audit log's hash chain")
    s.add_argument("file"); s.add_argument("--key-env", help="env var holding the HMAC key")
    s.add_argument("--anchor", help="expected last hash, to detect tail truncation")
    s = sub.add_parser("serve", help="secure an existing HTTP service (no code changes)")
    s.add_argument("--upstream", required=True); s.add_argument("--as", dest="name", default="default")
    s.add_argument("--listen", default="127.0.0.1:8443")
    s.add_argument("--audit", help="audit log file"); s.add_argument("--audit-key-env")
    s = sub.add_parser("proxy", help="local plain-HTTP door that tunnels through QPC (no client changes)")
    s.add_argument("--to", required=True); s.add_argument("--server", required=True, help="pinned peer name or card")
    s.add_argument("--as", dest="name", default="default"); s.add_argument("--listen", default="127.0.0.1:9000")
    sub.add_parser("selftest", help="run an end-to-end self check")
    a = p.parse_args(argv)

    if a.cmd == "selftest":
        return selftest()
    if a.cmd == "audit-verify":
        from .audit import AuditLog
        key = os.environ[a.key_env].encode() if a.key_env else None
        ok, n, err = AuditLog.verify(a.file, key, a.anchor)
        print(f"OK: {n} entries, chain intact" if ok else f"FAILED after {n} entries: {err}")
        return 0 if ok else 1
    if a.cmd in ("serve", "proxy"):
        import uvicorn
        from . import sidecar
        from .asgi import QPCMiddleware
        host, _, port = a.listen.rpartition(":")
        if a.cmd == "serve":
            from .audit import AuditLog
            log = AuditLog(a.audit, os.environ[a.audit_key_env].encode() if a.audit_key_env else None) if a.audit else None
            agent = Agent(a.name, strict=True, audit=log)  # only peers you pinned with `qpc trust`
            app = QPCMiddleware(sidecar.upstream_app(a.upstream), agent)
            print(f"qpc serve: {a.listen} -> {a.upstream}  (identity {agent.fingerprint[:16]}…)", flush=True)
        else:
            agent = Agent(a.name)
            app = sidecar.local_proxy_app(agent, a.to, a.server)
            print(f"qpc proxy: http://{a.listen} -> {a.to} over QPC", flush=True)
        uvicorn.run(app, host=host or "127.0.0.1", port=int(port), log_level="warning")
        return 0
    ag = _agent(a)
    if a.cmd == "rotate":
        print(base64.b64encode(ag.rotate(int(a.grace_days * 86400))).decode())
        print(f"new fingerprint {ag.fingerprint}", file=sys.stderr)
        return 0
    if a.cmd == "revoke-cert":
        print(base64.b64encode(ag.revocation_certificate(a.reason)).decode())
        return 0
    if a.cmd == "revoke":
        print("revoked", ag.revoke_peer(a.peer, a.reason)[:16] + "…")
        return 0
    if a.cmd == "apply":
        print(ag.apply(base64.b64decode(sys.stdin.read())))
        return 0
    if a.cmd in ("init", "card"):
        print(ag.card if a.cmd == "card" else f"fingerprint {ag.fingerprint}")
    elif a.cmd == "trust":
        ag.add_peer(a.peer, a.card)
    elif a.cmd == "seal":
        print(base64.b64encode(ag.seal(a.peer, sys.stdin.buffer.read())).decode())
    elif a.cmd == "open":
        sys.stdout.buffer.write(ag.open(base64.b64decode(sys.stdin.read())).data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
