"""QPC: plug-and-play hybrid post-quantum cryptography for AI agents.

    from qpc import Agent
    alice, bob = Agent("alice"), Agent("bob")
    alice.add_peer("bob", bob.card); bob.add_peer("alice", alice.card)
    blob = alice.seal("bob", {"task": "run"})
    print(bob.open(blob).json())
"""
from .agent import Agent, Message
from .audit import AuditLog
from .errors import (KeyChanged, QPCError, ReplayError, RevokedPeer, UntrustedPeer,
                     VerificationError)
from .identity import Identity, PublicIdentity
from .trust import TrustStore

__all__ = ["Agent", "Message", "Identity", "PublicIdentity", "TrustStore",
           "AuditLog", "RevokedPeer", "QPCError", "VerificationError", "ReplayError", "UntrustedPeer", "KeyChanged"]
__version__ = "0.1.0"
