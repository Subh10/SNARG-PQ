# SNARG-PQ Tenant Assertion v1 — Binary Wire Format

**Status:** specification for cross-language conformance testing; not production approval.  
**Implementation reference:** `crates/snarg-pq-core/src/tenant_assertion_v1.rs`  
**Scope:** exact payload bytes and detached signature input. This format does not authenticate an upstream identity or authorize tenant membership by itself.

## 1. Fixed envelope

The payload is a concatenation of fields in the exact order below. All integers are unsigned, big-endian. Strings are UTF-8 byte sequences prefixed by a two-byte unsigned big-endian byte length. Empty strings, embedded NUL bytes, invalid UTF-8, and values above the stated byte limit are rejected. No Unicode normalization, case folding, URL normalization, or implicit trimming is performed.

| Order | Field | Encoding / limit |
|---:|---|---|
| 1 | Magic | 8 bytes: ASCII `SNARGTID` |
| 2 | Format version | u8; exactly 1 |
| 3 | Signature algorithm ID | u8; exactly 1 (Ed25519) |
| 4 | tenant_id | length-prefixed UTF-8; 1–128 bytes |
| 5 | subject_id | length-prefixed UTF-8; 1–256 bytes |
| 6 | actor_type | u8; 1 human, 2 service, 3 worker |
| 7 | issuer | length-prefixed UTF-8; 1–128 bytes |
| 8 | audience | length-prefixed UTF-8; 1–128 bytes |
| 9 | key_id | length-prefixed UTF-8; 1–64 bytes |
| 10 | operation_scope | length-prefixed UTF-8; 1–128 bytes |
| 11 | issued_at | u64 Unix seconds |
| 12 | expires_at | u64 Unix seconds; greater than issued_at and at most 60 seconds later |
| 13 | backend_pid | u32 |
| 14 | transaction_id | u64 |
| 15 | nonce | exactly 32 bytes |
| 16 | membership_version | u64 |
| 17 | decision_id | exactly 16 bytes |

The maximum payload size is 939 bytes. The reference fixture payload is 199 bytes. Decoders must reject truncation, trailing bytes, unsupported version/algorithm, invalid actor types, invalid lifetime, malformed strings, and payloads larger than 939 bytes.

## 2. Signature input

The signature is detached Ed25519 over the exact byte concatenation:

`ASCII("SNARG-PQ/TENANT-ASSERTION/v1") || 0x00 || payload`

The domain prefix is exactly 29 bytes, including the final NUL byte. The payload must be validated as a complete v1 message before signature verification. Public keys are exactly 32 bytes; signatures are exactly 64 bytes. No JSON serialization, re-encoding, or field reconstruction is permitted before verification.

## 3. Positive reference vector

The following values are the Rust implementation's fixed test vector. Hex strings are lowercase, with no separators.

- Public key (32 bytes): `ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2`
- Detached signature (64 bytes): `d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01`
- Payload (199 bytes):

```text
534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f
```

Decoded fixture fields:
- tenant_id: `tenant-alpha`
- subject_id: `user-123`
- actor_type: `1` (human)
- issuer: `https://issuer.example`
- audience: `snarg-pq-postgresql`
- key_id: `test-key-1`
- operation_scope: `telemetry.events.read`
- issued_at: `1700000000`
- expires_at: `1700000060`
- backend_pid: `4242`
- transaction_id: `987654321`
- nonce: `00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff`
- membership_version: `7`
- decision_id: `102132435465768798a9bacbdcedfe0f`

## 4. Required cross-language negative vectors

A conforming PostgreSQL implementation and any broker implementation must reject at least:
1. Each proper prefix of the positive payload.
2. The positive payload with one trailing byte.
3. A payload over 939 bytes.
4. Wrong magic, version, or algorithm ID.
5. Actor type 0 or 4.
6. Empty, over-limit, NUL-containing, or invalid-UTF-8 string fields.
7. Expiry equal to issue time or more than 60 seconds later.
8. A modified payload with the original signature.
9. Public keys not exactly 32 bytes and signatures not exactly 64 bytes.
10. A validly signed assertion with wrong audience, expired time, wrong backend/transaction, replayed nonce, revoked key, or stale membership version.

The final group is semantic verifier behavior and must be tested separately from pure byte decoding.

## 5. Security and implementation boundaries

- The vector key is test-only. It must never be used outside conformance tests.
- This specification does not establish trusted issuer configuration, upstream OIDC/workload authentication, membership authorization, signing-key custody, key rotation, nonce issuance/consumption, or transaction pinning.
- `tenant_id`, `subject_id`, actor type, and operation scope are claims to be checked against trusted authority and the live database challenge; their presence in a signed payload alone does not make the request authorized.
- An independent PL/pgSQL decoder contract now consumes the published payload vector byte-for-byte and checks field extraction, full input consumption, every proper prefix, trailing bytes, malformed envelope/strings, actor type, and lifetime boundaries. A separate PostgreSQL pgsodium contract verifies the exact `DOMAIN || PAYLOAD` signature and rejects payload tampering and domain omission. These are disposable CI tests, not a production parser or production identity verifier; cross-language conformance remains limited to the published vector and currently implemented negative cases.
- Do not convert existing production migrations or change legacy cryptographic domain separators as part of this specification task.
