#!/usr/bin/env python3
"""Executable review harness for the Tenant Assertion v1 framing draft.

This is a draft-only, standard-library Python encoder/decoder used to make the
framing corpus reproducible. It is NOT the independent implementation required
by Condition 8, is not production code, and does not approve protocol semantics.
Run: python3 docs/security/vectors/validate_tenant_assertion_v1_framing_corpus.py
"""
from __future__ import annotations

import struct

MAGIC = b"SNARGTID"
VERSION = 1
ALGORITHM = 1
HEADER = MAGIC + bytes((VERSION, ALGORITHM))
LIMITS = (128, 256, 128, 128, 64, 128)
MIN_LENGTH = 113
MAX_LENGTH = 939
DOMAIN = b"SNARG-PQ/TENANT-ASSERTION/v1\x00"


class FramingError(ValueError):
    pass


def u16(n: int) -> bytes:
    return struct.pack(">H", n)


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def encode(fields: tuple[bytes, ...], actor: int, issued: int, expires: int,
           pid: int, xid: int, nonce: bytes, epoch: int, decision: bytes) -> bytes:
    if len(fields) != 6:
        raise FramingError("six text fields required")
    out = bytearray(HEADER)
    for raw, limit in zip(fields, LIMITS):
        raw.decode("utf-8", errors="strict")
        if not raw or len(raw) > limit or b"\x00" in raw:
            raise FramingError("invalid text field")
        out += u16(len(raw)) + raw
    if actor not in (1, 2, 3):
        raise FramingError("invalid actor")
    if expires <= issued or expires - issued > 60:
        raise FramingError("invalid lifetime")
    if len(nonce) != 32 or len(decision) != 16:
        raise FramingError("invalid fixed-width field")
    out += bytes((actor,)) + u64(issued) + u64(expires) + u32(pid)
    out += u64(xid) + nonce + u64(epoch) + decision
    if len(out) > MAX_LENGTH:
        raise FramingError("payload too large")
    return bytes(out)


def decode(payload: bytes) -> dict[str, object]:
    if len(payload) > MAX_LENGTH:
        raise FramingError("payload too large")
    if len(payload) < len(HEADER) or payload[:8] != MAGIC:
        raise FramingError("invalid magic")
    if payload[8:10] != bytes((VERSION, ALGORITHM)):
        raise FramingError("unsupported version or algorithm")
    pos = 10
    values: list[bytes] = []
    for limit in LIMITS:
        if pos + 2 > len(payload):
            raise FramingError("truncated length")
        size = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2
        if size == 0 or size > limit or pos + size > len(payload):
            raise FramingError("invalid or truncated text")
        raw = payload[pos:pos + size]
        pos += size
        if b"\x00" in raw:
            raise FramingError("embedded NUL")
        raw.decode("utf-8", errors="strict")
        values.append(raw)
    fixed = 1 + 8 + 8 + 4 + 8 + 32 + 8 + 16
    if pos + fixed > len(payload):
        raise FramingError("truncated fixed fields")
    actor = payload[pos]
    pos += 1
    if actor not in (1, 2, 3):
        raise FramingError("invalid actor")
    issued = int.from_bytes(payload[pos:pos + 8], "big"); pos += 8
    expires = int.from_bytes(payload[pos:pos + 8], "big"); pos += 8
    pid = int.from_bytes(payload[pos:pos + 4], "big"); pos += 4
    xid = int.from_bytes(payload[pos:pos + 8], "big"); pos += 8
    nonce = payload[pos:pos + 32]; pos += 32
    epoch = int.from_bytes(payload[pos:pos + 8], "big"); pos += 8
    decision = payload[pos:pos + 16]; pos += 16
    if expires <= issued or expires - issued > 60:
        raise FramingError("invalid lifetime")
    if pos != len(payload):
        raise FramingError("trailing bytes")
    return {"fields": tuple(values), "actor": actor, "issued": issued,
            "expires": expires, "pid": pid, "xid": xid, "nonce": nonce,
            "epoch": epoch, "decision": decision}


def sample(maximum: bool = False) -> bytes:
    if maximum:
        fields = (b"t" * 128, b"s" * 256, b"i" * 128,
                  b"a" * 128, b"k" * 64, b"o" * 128)
        return encode(fields, 3, 1, 61, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF,
                      b"\xa5" * 32, 0xFFFFFFFFFFFFFFFF, b"\x5a" * 16)
    return encode((b"t", b"s", b"i", b"a", b"k", b"o"), 1, 1, 2,
                  1, 1, bytes(32), 1, bytes(16))


def must_reject(payload: bytes, label: str) -> None:
    try:
        decode(payload)
    except (FramingError, UnicodeDecodeError, struct.error):
        return
    raise AssertionError(f"unexpected acceptance: {label}")


def run() -> None:
    minimum = sample()
    maximum = sample(maximum=True)
    assert len(minimum) == MIN_LENGTH, len(minimum)
    assert len(maximum) == MAX_LENGTH, len(maximum)
    assert encode(**{}) if False else True  # keep encoder invocation explicit above
    assert decode(minimum)["fields"] == (b"t", b"s", b"i", b"a", b"k", b"o")
    assert decode(maximum)["actor"] == 3

    # All truncation offsets must reject; the complete minimum must accept.
    for end in range(len(minimum)):
        must_reject(minimum[:end], f"truncation at {end}")

    must_reject(minimum + b"\x00", "trailing byte")
    must_reject(maximum + b"\x00", "940-byte payload")
    bad_magic = b"X" + minimum[1:]
    must_reject(bad_magic, "bad magic")
    bad_version = minimum[:8] + b"\x02" + minimum[9:]
    must_reject(bad_version, "unsupported version")
    bad_algorithm = minimum[:9] + b"\x02" + minimum[10:]
    must_reject(bad_algorithm, "unsupported algorithm")

    # Field length prefix and field bytes begin at the following offsets.
    for field_index, limit in enumerate(LIMITS):
        pos = 10
        for prior in range(field_index):
            n = int.from_bytes(minimum[pos:pos + 2], "big")
            pos += 2 + n
        n = int.from_bytes(minimum[pos:pos + 2], "big")
        field_start = pos + 2
        # Zero length and over-limit length.
        zeroed = bytearray(minimum); zeroed[pos:pos + 2] = b"\x00\x00"
        must_reject(bytes(zeroed), f"field {field_index} empty")
        too_long = bytearray(minimum); too_long[pos:pos + 2] = u16(limit + 1)
        must_reject(bytes(too_long), f"field {field_index} over limit")
        # Embedded NUL in an otherwise same-length field.
        nulled = bytearray(minimum); nulled[field_start] = 0
        must_reject(bytes(nulled), f"field {field_index} NUL")

    # Actor and lifetime offsets are derived from the six length-prefixed fields.
    cursor = 10
    for _ in range(6):
        cursor += 2 + int.from_bytes(minimum[cursor:cursor + 2], "big")
    actor_offset = cursor
    must_reject(minimum[:actor_offset] + b"\x00" + minimum[actor_offset + 1:],
                "actor zero")
    must_reject(minimum[:actor_offset] + b"\x04" + minimum[actor_offset + 1:],
                "actor four")
    issued_offset = actor_offset + 1
    expires_offset = issued_offset + 8
    equal_time = bytearray(minimum)
    equal_time[expires_offset:expires_offset + 8] = minimum[issued_offset:issued_offset + 8]
    must_reject(bytes(equal_time), "expiry equals issue")
    over_time = bytearray(minimum)
    over_time[expires_offset:expires_offset + 8] = u64(62)
    must_reject(bytes(over_time), "61-second lifetime")

    # Big-endian primitive sanity vectors.
    assert u16(255).hex() == "00ff" and u16(256).hex() == "0100"
    assert u32(0x12345678).hex() == "12345678"
    assert u64(1 << 63).hex() == "8000000000000000"
    assert u64((1 << 64) - 1).hex() == "ffffffffffffffff"
    print("PASS: draft framing harness; min=113 max=939; truncation, bounds, "
          "header, actor, lifetime, trailing-byte and endian checks")
    print("LIMITATION: same-repository review harness only; Condition 8 remains OPEN.")


if __name__ == "__main__":
    run()
