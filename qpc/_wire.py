"""Minimal, strict length-prefixed encoding used by every QPC message."""
from __future__ import annotations

MAX_FIELD = 16 * 1024 * 1024


class WireError(ValueError):
    pass


def pack(*fields: bytes) -> bytes:
    out = bytearray()
    for f in fields:
        if len(f) > MAX_FIELD:
            raise WireError("field too large")
        out += len(f).to_bytes(4, "big") + f
    return bytes(out)


def unpack(data: bytes, count: int) -> list[bytes]:
    """Parse exactly `count` fields; reject truncation and trailing bytes."""
    fields, pos = [], 0
    for _ in range(count):
        if pos + 4 > len(data):
            raise WireError("truncated message")
        n = int.from_bytes(data[pos:pos + 4], "big")
        pos += 4
        if n > MAX_FIELD or pos + n > len(data):
            raise WireError("bad field length")
        fields.append(bytes(data[pos:pos + n]))
        pos += n
    if pos != len(data):
        raise WireError("trailing bytes")
    return fields
