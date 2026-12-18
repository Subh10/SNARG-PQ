# SNARG-PQ Tenant Assertion Wire Format v1

**Status:** proposed design for review; not an approved production protocol.
**Scope:** deterministic assertion bytes shared by the Rust broker and PostgreSQL verifier.
**Tracking:** issue #177; experimental verifier PR #179.

This proposal deliberately does not use JSON, JSONB text, or CBOR. The v1 assertion is a fixed-order, length-prefixed binary record so PostgreSQL can validate bounds and extract fields directly from `bytea` without relying on a JSON/CBOR parser or an undocumented database canonicalizer. It is a SNARG-PQ protocol proposal, not a general-purpose serialization format.

## 1. Signed message

The detached Ed25519 signature is computed over the exact concatenation:

`DOMAIN || PAYLOAD`

where DOMAIN is the 31-byte ASCII sequence `SNARG-PQ/TENANT-ASSERTION/v1\0` and PAYLOAD is the binary record below. The domain is new and specific to tenant assertions; it does not replace or rename existing cryptographic domain separators.

The transport response carries `payload` and a 64-byte detached signature separately. The key identifier is inside the signed payload. The verifier must select a trusted public key using the parsed issuer and key_id, then verify the signature over DOMAIN || PAYLOAD before establishing a tenant binding.

## 2. Payload layout

All integers are unsigned, big-endian. Strings are strict UTF-8, must be non-empty, and are prefixed by a 16-bit byte length (not character count). No NUL terminator is included. The parser rejects invalid UTF-8, overlong encodings, embedded NUL, and any trailing bytes.

| Order | Field | Encoding | Bound / rule |
|---:|---|---|---|
| 1 | magic | 8 fixed bytes | ASCII `SNARGTID` |
| 2 | version | u8 | exactly 1 |
| 3 | algorithm | u8 | exactly 1 = Ed25519 |
| 4 | tenant_id | u16 length + UTF-8 | 1–128 bytes |
| 5 | subject_id | u16 length + UTF-8 | 1–256 bytes |
| 6 | actor_type | u8 | 1 human, 2 service, 3 worker |
| 7 | issuer | u16 length + UTF-8 | 1–128 bytes |
| 8 | audience | u16 length + UTF-8 | exactly configured audience; max 128 bytes |
| 9 | key_id | u16 length + UTF-8 | 1–64 bytes |
| 10 | operation_scope | u16 length + UTF-8 | 1–128 bytes; stable product-owned permission key |
| 11 | issued_at | u64 | Unix seconds |
| 12 | expires_at | u64 | Unix seconds; greater than issued_at; lifetime <= 60 seconds |
| 13 | backend_pid | u32 | exact live PostgreSQL backend PID |
| 14 | transaction_id | u64 | exact top-level transaction ID from challenge |
| 15 | nonce | 32 fixed bytes | CSPRNG challenge nonce |
| 16 | membership_version | u64 | authoritative membership version checked by broker |
| 17 | decision_id | 16 fixed bytes | opaque audit correlation identifier |

The complete payload is at most 1,200 bytes. Implementations must enforce the total-size bound before allocating or parsing. The parser must consume every byte and reject truncation, overflow, unsupported enum values, empty strings, duplicate/extra fields (not representable in this fixed layout), and any version/algorithm other than the values above.

## 3. Authorization semantics

- The broker derives issuer, subject, and actor_type from a validated authentication mechanism; caller-supplied values are not authoritative.
- The broker resolves the requested tenant against authoritative, active membership and checks operation_scope before signing.
- tenant_id is the authorized tenant, not merely the caller's requested tenant.
- audience is fixed by verifier deployment configuration.
- membership_version identifies the exact authority version checked. The deployment must define how revocation is enforced between issuance and verification; a short expiry alone is not an instantaneous revocation mechanism.
- decision_id correlates the signed assertion with a durable authority decision/audit record. It is not a bearer credential.
- The database still validates challenge nonce, backend PID, transaction ID, time bounds, issuer, audience, key status, and signature. The binary format does not itself establish membership; that trust comes from the broker's authenticated authority decision.

## 4. Parsing and verification order

1. Reject NULL, undersized, or oversized payloads and signatures not exactly 64 bytes.
2. Parse the fixed fields with checked offset arithmetic; reject malformed lengths, invalid UTF-8, invalid enum values, and trailing bytes.
3. Enforce magic, version, algorithm, configured audience, issuer/key_id syntax, timestamp range, and <=60-second lifetime.
4. Locate an active trusted public key by the signed issuer + key_id pair.
5. Verify Ed25519 over DOMAIN || exact original PAYLOAD bytes. Never re-encode parsed fields before signature verification.
6. Compare nonce, backend PID, and top-level transaction ID to the live, unconsumed challenge in the same transaction.
7. Atomically consume the challenge and establish the transaction binding. Any failure returns denial without a partially usable binding.

The SQL implementation must use checked bounds before every `substring`, `get_byte`, integer conversion, or text conversion. It must not cast attacker-controlled oversized numeric values before validating their encoded width. Signature verification must occur over the original byte sequence.

## 5. Cross-language conformance vectors

A vector bundle must be committed alongside the first implementation and consumed unchanged by both Rust and PostgreSQL tests. Each vector contains:
- human-readable field values;
- payload bytes as lowercase hex;
- domain bytes as lowercase hex;
- signed-message bytes (domain || payload) as lowercase hex;
- public key and detached signature as lowercase hex for positive vectors;
- expected parser and verifier outcome.

Required positive vector: one valid human assertion with a 60-second lifetime and matching challenge.
Required negative vectors: 61-second lifetime; expiry; future issued_at beyond allowed clock skew; wrong audience; wrong issuer; unknown/revoked key; invalid actor enum; malformed UTF-8; truncated length/value; trailing byte; oversized payload; wrong signature; changed tenant; changed operation_scope; wrong nonce; wrong backend PID; wrong transaction ID; replayed challenge; stale membership version according to the deployment revocation policy.

The vector generator must be deterministic (fixed test key, fixed timestamps, fixed identifiers and nonce). Test private keys are fixtures only and must never be reused outside tests. Rust and PostgreSQL tests must assert byte-for-byte equality before checking signatures. CI must fail if either implementation silently normalizes or re-encodes payload bytes.

## 6. PostgreSQL feasibility gate

The prototype verifier currently parses JSONB and uses pgsodium for Ed25519. Before implementing this binary profile, prove that the selected PostgreSQL verifier can:
- safely parse this exact bounded layout using built-in bytea operations;
- verify Ed25519 over DOMAIN || PAYLOAD using a provider-supported primitive;
- preserve exact input bytes for signature verification;
- reject all malformed vectors without raising an unhandled error or creating a binding.

The SQL parser should be implemented as a small, auditable, schema-qualified function with fixed safe search_path and a dedicated NOLOGIN owner. Avoid dynamic SQL and unbounded allocations. A provider that cannot support the required signature primitive is unsupported; do not silently downgrade to HMAC or caller-supplied identity.

## 7. Decisions still required

This proposal does not settle:
- supported PostgreSQL/provider matrix and signature-verification primitive;
- exact issuer and audience configuration for each deployment profile;
- principal/tenant identifier character policy and normalization;
- allowed clock skew and authoritative revocation propagation;
- whether the decision audit record is synchronously available to the verifier;
- key rotation overlap and emergency revocation behavior.

These must be decided and tested before production adoption. PR #179 remains a disposable PoC; this document does not authorize production migrations, broker implementation, merge, or changes to main.
