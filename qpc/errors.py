class QPCError(Exception):
    """Base class for all QPC failures."""

class VerificationError(QPCError):
    """Signature, binding, freshness or integrity check failed."""

class ReplayError(QPCError):
    """Message id was already seen."""

class UntrustedPeer(QPCError):
    """Peer identity is not trusted under the current policy."""

class KeyChanged(UntrustedPeer):
    """A known peer name now presents a different identity (possible MITM)."""

class RevokedPeer(UntrustedPeer):
    """The peer's key was revoked, rotated out, or expired."""
