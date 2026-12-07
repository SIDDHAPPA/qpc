"""qpc command line: keygen, card, trust, seal/open, selftest."""
from __future__ import annotations

import argparse
import base64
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
    sub.add_parser("selftest", help="run an end-to-end self check")
    a = p.parse_args(argv)

    if a.cmd == "selftest":
        return selftest()
    ag = _agent(a)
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
