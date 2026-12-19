# SNARG-PQ Tenant Assertion v1 — deterministic test vector

**Fixture status:** test-only; not a production credential.
**Purpose:** one byte-for-byte encoding/signature fixture for Rust and PostgreSQL conformance tests.

## Field values

| Field | Value |
|---|---|
| magic | `SNARGTID` |
| version | 1 |
| algorithm | 1 (Ed25519) |
| tenant_id | `tenant-alpha` |
| subject_id | `user-123` |
| actor_type | 1 (human) |
| issuer | `https://issuer.example` |
| audience | `snarg-pq-postgresql` |
| key_id | `test-key-1` |
| operation_scope | `telemetry.events.read` |
| issued_at | 1700000000 |
| expires_at | 1700000060 |
| backend_pid | 4242 |
| transaction_id | 987654321 |
| nonce | `00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff` |
| membership_version | 7 |
| decision_id | `102132435465768798a9bacbdcedfe0f` |

## Expected bytes

- Domain (29 bytes): `534e4152472d50512f54454e414e542d415353455254494f4e2f763100`
- Payload length: **199 bytes**
- Payload hex:

```
534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f
```

- Public key (32 bytes): `ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2`
- Detached Ed25519 signature over DOMAIN || PAYLOAD (64 bytes):

```
d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01
```

## Required assertions

1. Rust encoder output equals PAYLOAD hex exactly.
2. PostgreSQL parser extracts every field above and reports full input consumption (199 bytes).
3. Both implementations verify the detached signature over the exact 29-byte DOMAIN concatenated with the original PAYLOAD.
4. Changing any payload byte without changing the signature is rejected.
5. Appending one byte, truncating one byte, changing a length prefix, or passing a payload larger than 939 bytes is rejected before a binding is established.

The fixture private key is intentionally not included. This vector is for verification/encoding conformance, not signing-key regeneration. Use a separate disposable deterministic test-key fixture in the test harness if signature regeneration is required; never use test key material in a deployed broker.
