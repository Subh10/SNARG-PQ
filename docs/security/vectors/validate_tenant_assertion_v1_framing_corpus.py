#!/usr/bin/env python3
"""Executable review harness for the Tenant Assertion v1 framing draft.

Draft-only, standard-library conformance aid. It is NOT the independent
implementation required by Condition 8, is not production code, and does not
approve unresolved protocol semantics.

Run:
  python3 docs/security/vectors/validate_tenant_assertion_v1_framing_corpus.py
"""
from __future__ import annotations

import struct

MAGIC = b"SNARGTID"
VERSION = 1
ALGORITHM = 1
HEADER = MAGIC + bytes((VERSION, ALGORITHM))
FIELD_NAMES = ("tenant_id", "subject_id", "issuer", "audience", "key_id", "operation_scope")
LIMITS = (128, 256, 128, 128, 64, 128)
MIN_LENGTH = 113
MAX_LENGTH = 939
MIN_VECTOR_HEX = (
    "534e41524754494401010001740001730100016900016100016b00016f0000000000000001"
    "000000000000000200000001000000000000000100000000000000000000000000000000"
    "000000000000000000000000000000000000000000000001000000000000000000000000"
    "00000000"
)


class FramingError(ValueError):
    pass


def u16(n: int) -> bytes:
    return struct.pack(">H", n)


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def encode(fields: tuple[bytes, ...], actor: int = 1, issued: int = 1,
           expires: int = 2, pid: int = 1, xid: int = 1,
           nonce: bytes = bytes(32), epoch: int = 1,
           decision: bytes = bytes(16)) -> bytes:
    if len(fields) != 6:
        raise FramingError("six text fields required")
    out = bytearray(HEADER)
    for raw, limit in zip(fields, LIMITS):
        try:
            raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise FramingError("invalid UTF-8") from exc
        if not raw or len(raw) > limit or b"\\x00" in raw:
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
        if b"\\x00" in raw:
            raise FramingError("embedded NUL")
        try:
            raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise FramingError("invalid UTF-8") from exc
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


def must_reject_payload(payload: bytes, label: str) -> None:
    try:
        decode(payload)
    except FramingError:
        return
    raise AssertionError(f"decoder unexpectedly accepted: {label}")


def must_reject_encode(fields: tuple[bytes, ...], label: str) -> None:
    try:
        encode(fields)
    except FramingError:
        return
    raise AssertionError(f"encoder unexpectedly accepted: {label}")


def sample(maximum: bool = False) -> bytes:
    if maximum:
        fields = tuple(bytes((97 + i,)) * limit for i, limit in enumerate(LIMITS))
        return encode(fields, actor=3, issued=1, expires=61,
                      pid=0xFFFFFFFF, xid=0xFFFFFFFFFFFFFFFF,
                      nonce=b"\\xa5" * 32, epoch=0xFFFFFFFFFFFFFFFF,
                      decision=b"\\x5a" * 16)
    return encode((b"t", b"s", b"i", b"a", b"k", b"o"))


def replace_field(payload: bytes, field_index: int, raw: bytes) -> bytes:
    """Rebuild one text field while preserving every other field and suffix."""
    pos = 10
    for _ in range(field_index):
        n = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2 + n
    old_n = int.from_bytes(payload[pos:pos + 2], "big")
    return payload[:pos] + u16(len(raw)) + raw + payload[pos + 2 + old_n:]


def multibyte_exact(limit: int) -> bytes:
    # UTF-8 é is two octets; use ASCII padding for odd byte limits.
    pairs = limit // 2
    return (b"\\xc3\\xa9" * pairs) + (b"x" if limit % 2 else b"")


def run() -> None:
    minimum = sample()
    maximum = sample(maximum=True)

    # Published exact minimum vector, exact bounds and round-trip bytes.
    assert len(bytes.fromhex(MIN_VECTOR_HEX)) == MIN_LENGTH
    assert minimum.hex() == MIN_VECTOR_HEX, "minimum vector differs from published hex"
    assert len(minimum) == MIN_LENGTH
    assert len(maximum) == MAX_LENGTH
    assert encode(tuple(decode(minimum)["fields"])) == minimum
    assert encode(tuple(decode(maximum)["fields"]), actor=3, issued=1, expires=61,
                  pid=0xFFFFFFFF, xid=0xFFFFFFFFFFFFFFFF, nonce=b"\\xa5" * 32,
                  epoch=0xFFFFFFFFFFFFFFFF, decision=b"\\x5a" * 16) == maximum

    # Every prefix shorter than the valid minimum must reject.
    for end in range(len(minimum)):
        must_reject_payload(minimum[:end], f"truncation at {end}")

    must_reject_payload(minimum + b"\\x00", "trailing byte")
    must_reject_payload(maximum + b"\\x00", "940-byte payload")
    must_reject_payload(b"X" + minimum[1:], "bad magic")
    must_reject_payload(minimum[:8] + b"\\x02" + minimum[9:], "bad version")
    must_reject_payload(minimum[:9] + b"\\x02" + minimum[10:], "bad algorithm")

    # Exercise every field at 0, 1, max-1, max, and max+1 octets.
    for i, (name, limit) in enumerate(zip(FIELD_NAMES, LIMITS)):
        for size in (0, 1, limit - 1, limit, limit + 1):
            raw = b"q" * size
            fields = [b"z"] * 6
            fields[i] = raw
            label = f"{name} length {size}"
            if size == 0 or size > limit:
                must_reject_encode(tuple(fields), label)
            else:
                encoded = encode(tuple(fields))
                assert decode(encoded)["fields"][i] == raw

        # Rebuild a valid payload so rejection is caused by this field itself.
        empty = replace_field(minimum, i, b"")
        must_reject_payload(empty, f"{name} empty field")
        nulled = replace_field(minimum, i, b"\\x00")
        must_reject_payload(nulled, f"{name} embedded NUL")
        invalid_utf8 = replace_field(minimum, i, b"\\xc0\\xaf")
        must_reject_payload(invalid_utf8, f"{name} invalid UTF-8")

        exact_utf8 = multibyte_exact(limit)
        fields = [b"z"] * 6
        fields[i] = exact_utf8
        assert len(exact_utf8) == limit
        assert decode(encode(tuple(fields)))["fields"][i] == exact_utf8
        if limit < 65535:
            over_utf8 = exact_utf8 + b"x"
            fields[i] = over_utf8
            must_reject_encode(tuple(fields), f"{name} multibyte max+1")

    # Actor boundaries and lifetime equality, reversal, 60 and 61 seconds.
    cursor = 10
    for _ in range(6):
        cursor += 2 + int.from_bytes(minimum[cursor:cursor + 2], "big")
    actor_offset = cursor
    for actor in (0, 4):
        must_reject_payload(minimum[:actor_offset] + bytes((actor,)) +
                            minimum[actor_offset + 1:], f"actor {actor}")
    issued_offset = actor_offset + 1
    expires_offset = issued_offset + 8
    equal_time = bytearray(minimum)
    equal_time[expires_offset:expires_offset + 8] = u64(1)
    must_reject_payload(bytes(equal_time), "expiry equals issue")
    reversed_time = bytearray(minimum)
    reversed_time[expires_offset:expires_offset + 8] = u64(0)
    must_reject_payload(bytes(reversed_time), "expiry before issue")
    at_60 = bytearray(minimum)
    at_60[expires_offset:expires_offset + 8] = u64(61)
    assert decode(bytes(at_60))["expires"] == 61
    at_61 = bytearray(minimum)
    at_61[expires_offset:expires_offset + 8] = u64(62)
    must_reject_payload(bytes(at_61), "61-second lifetime")

    # Big-endian sanity vectors, including length-prefix transition 255 -> 256.
    assert u16(1).hex() == "0001"
    assert u16(255).hex() == "00ff" and u16(256).hex() == "0100"
    assert u16(65535).hex() == "ffff"
    assert u32(0x12345678).hex() == "12345678"
    assert u32(0xFFFFFFFF).hex() == "ffffffff"
    assert u64(1 << 63).hex() == "8000000000000000"
    assert u64((1 << 64) - 1).hex() == "ffffffffffffffff"

    print("PASS: draft framing harness; min=113 max=939; exact minimum hex; "
          "all field boundaries; multibyte UTF-8; invalid UTF-8; NUL; "
          "truncation; header; actor; lifetime; trailing bytes; endian checks")
    print("LIMITATION: same-repository review harness only; Condition 8 remains OPEN.")


if __name__ == "__main__":
    run()
