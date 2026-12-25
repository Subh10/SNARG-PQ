# Gate A — Immutable Verifier Evidence and Digest Format

Status: proposed documentation-only design, stacked on PR #266. This document recommends a storage representation and a versioned digest framing for review. It does not authorize DDL, migrations, verifier implementation, grants, deployment, release, or merge. Gate A remains OPEN.

## 1. Decision requested

Approve or revise these two proposals before any production schema work:

1. Store verifier evidence as typed, nullable evidence columns on the canonical `authorization_decisions` row (rather than a separate evidence table).
2. Define digest format V1 as SHA-256 over a domain-separated, length-framed sequence containing the exact received signed-envelope bytes. Do not parse and reserialize claims before hashing.

These are design recommendations, not approved implementation decisions.

## 2. Storage recommendation: typed columns on the decision row

Verifier evidence is intrinsic to one authorization decision and must share its atomic lifecycle. The recommended representation is a typed set of columns on `authorization_decisions`, added only through a separately reviewed migration.

Candidate field groups:

- Evidence state/format: evidence status, evidence format version, digest algorithm identifier, digest framing version.
- Transaction identity: top-level transaction ID captured inside the protected transaction using `pg_current_xact_id()` and stored as PostgreSQL `xid8`.
- Assertion identity: protocol/envelope identifier and version; issuer; subject; audience; key ID; immutable trust-anchor record ID/version.
- Verification result: verifier implementation/version, outcome, and a constrained machine-readable result code. Do not store caller-supplied free-form explanations as authoritative evidence.
- Digest: SHA-256 digest as exactly 32 bytes (`bytea`), with the framing version stored separately.
- Scope context: preserve tenant authorization epoch, catalogue version, and any protocol-defined scope version as distinct typed values. They are not substitutes for transaction ID or correlation ID.

### Why typed columns are preferred

- Decision and evidence are one physical row, so their commit/rollback is atomic without an additional evidence-to-decision FK.
- One-to-one cardinality is inherent; no second uniqueness constraint or evidence insertion path is needed.
- Avoids an additional FK key-share lock and a new relation's insertion/retention/cleanup lock edges in the already-sensitive Gate A lock graph.
- Makes required evidence fields directly queryable and independently constrainable; JSON details remain supplemental, not authoritative.
- Legacy decisions can retain NULL evidence fields and be explicitly classified as `legacy_unverified` without fabricating historical values.

### Required constraints and protections

- New decisions must satisfy a single, explicit evidence-state constraint: either a complete supported evidence tuple or an explicitly permitted non-verifiable/legacy state. No partially populated tuple may be represented as verified.
- The database must capture the live top-level transaction ID; callers must not provide or override it.
- Digest length must be exactly 32 bytes for SHA-256. The algorithm and framing versions must be explicit and supported by a version registry or closed constraint.
- Issuer, subject, audience, key identity, trust-anchor version, and verifier result must be derived from trusted verifier/deployment state, not copied from untrusted request fields.
- Runtime roles must not update or delete evidence after decision insertion. Direct table DML remains prohibited; controlled functions own insertion.
- Any evidence, decision, audit, outbox, challenge-consumption, binding, or protected-operation failure must roll back the complete transaction, except for the separately approved durable authorization-denial contract.
- Legacy rows remain explicitly `legacy_unverified`; no historical xid, digest, key version, or verification result may be invented.

A separate evidence relation should be reconsidered only if evidence must have an independent lifecycle, multiple evidence records per decision, or independent retention. If so, it requires a strict one-to-one FK/unique design, insertion ownership, lock-order analysis, audit linkage, and failure-injection tests before adoption.

## 3. Digest format V1

### 3.1 Input

The existing actor-attribution/verifier-evidence contract identifies the assertion format as **Tenant Assertion v1** and explicitly requires the digest to cover both the exact payload bytes and the detached-signature bytes. V1 below follows that contract.

The protocol adapter must expose the exact received payload byte sequence and exact detached-signature byte sequence before parsing, normalization, Unicode conversion, JSON reserialization, claim sorting, or whitespace changes. Do not hash parsed-and-reserialized claims. Do not invent an envelope by concatenating fields without the framing below.

The precise payload serialization and detached-signature encoding accepted by Tenant Assertion v1 must be confirmed against its authoritative byte-level protocol specification and verifier implementation before vectors are published. PR #260 establishes the signature algorithm and signed-message domain prefix, but does not define the complete binary payload grammar or detached-signature transport encoding. This document does not invent those upstream encoding rules.

#### 3.1.1 Cross-check against the protected verifier design

The protected transaction-bound verifier design in PR #260 establishes these protocol facts:

- The assertion is a canonical binary Tenant Assertion v1 payload.
- The detached Ed25519 signature is verified over the exact byte sequence `SNARG-PQ/TENANT-ASSERTION/v1\\0 || payload`.
- The verifier parses only enough of the original payload to resolve the key ID and challenge-bound fields, then verifies the signature over the original bytes; it must not reconstruct signed bytes from parsed fields.
- The signed assertion binds the challenge nonce, backend PID, top-level transaction ID, and exact operation scope.
- The verifier obtains the public key and expected issuer/audience constraints from the protected trust-anchor registry, not from caller-supplied fields.

**Important distinction:** the signature-verification message above is not the evidence-digest preimage. Digest V1 below fingerprints the exact payload and detached-signature byte strings as a pair, under its own domain-separated framing. The evidence digest must not be substituted for signature verification.

The current verifier design does **not** publish the complete binary payload grammar: field tags/order, integer widths and endianness, string encoding, length-prefix rules, duplicate-field behavior, canonicality rules, maximum lengths, or the precise detached-signature transport encoding. Those are blocking inputs for interoperable positive vectors. The protocol owner must publish or identify that authoritative byte-level specification and bind it to an implementation/version before expected digest values are approved.

## 3.2 Framing

Construct the preimage as the following byte sequence:

1. ASCII domain label: `SNARG-PQ/VERIFIER-EVIDENCE`
2. One zero byte (`0x00`) terminating the domain label.
3. Unsigned 16-bit digest-framing version, big-endian; V1 is `0x0001`.
4. Unsigned 64-bit payload length in bytes, big-endian.
5. The exact Tenant Assertion v1 payload bytes, unchanged.
6. Unsigned 64-bit detached-signature length in bytes, big-endian.
7. The exact detached-signature bytes, unchanged.

All lengths count bytes, not characters. Both length fields are unsigned 64-bit big-endian integers. Empty payloads or signatures are rejected by the protocol adapter unless Tenant Assertion v1 explicitly permits them; they must never be silently substituted.

Then calculate:

`digest = SHA-256(preimage)`

Store the 32 raw digest bytes in `bytea`. Lowercase hexadecimal is a display encoding only and must not be stored as the authoritative digest value.

The domain label, explicit framing version, two fixed-width lengths, and ordered byte fields prevent ambiguous concatenation and cross-purpose reuse. The digest is an integrity fingerprint of the exact payload/signature pair; it is not a signature, proof of successful verification, or replacement for trust-anchor and revocation checks.

### 3.3 Strict processing rules

- Reject unsupported framing versions and unsupported digest algorithms.
- Reject truncated envelopes, length mismatches, malformed envelopes, invalid encodings, and protocol-invalid signed content before creating an allow decision.
- Never hash parsed-and-reserialized claims.
- Never accept a caller-supplied digest as verifier evidence. The trusted verifier computes it.
- Do not silently trim, normalize, transcode, or repair bytes.
- The verifier must separately validate signature, issuer, subject, audience, time bounds, key status/version, algorithm policy, and required scope.
- A failed verification may produce a durable denial record only under the separately approved denial contract; infrastructure, database, audit, or outbox failure rolls back everything.

## 4. Required test vectors

Before implementation, publish machine-readable vectors containing:

- framing version and digest algorithm;
- exact payload bytes and detached-signature bytes in hexadecimal (not rendered/reformatted JSON);
- exact framed preimage bytes in hexadecimal, including both 64-bit lengths;
- expected 32-byte SHA-256 digest in hexadecimal;
- protocol adapter and envelope version.

For each positive vector, include negative mutations changing one property at a time: one payload byte, one signature byte, one payload-length byte, one signature-length byte, framing version, truncation, appended payload/signature byte, and unsupported assertion version. Each mutation must either produce a different digest or be rejected according to the protocol parser; it must never be silently normalized back to the positive vector.

Do not publish claimed V1 expected digests until the authoritative Tenant Assertion v1 payload serialization and detached-signature encoding are verified against the actual verifier implementation. The vector file must record the source/specification version used to obtain those encodings.

Independent implementations in the supported verifier languages must reproduce every preimage and digest byte-for-byte.

## 5. Transaction and audit linkage

- Capture `pg_current_xact_id()` within the same explicit top-level protected transaction that inserts the decision.
- The stored `xid8` identifies the database transaction; it is not a durable global event ID and must not replace the generated decision ID or correlation ID.
- The decision's audit event must reference the generated decision ID using the agreed typed target convention. Audit/outbox linkage remains atomic.
- The audit event may carry a reference or a carefully bounded copy of evidence metadata, but the typed decision columns remain authoritative.
- Do not store bearer tokens, private keys, full assertions, raw detached credentials, or other secret material in audit details or outbox payloads.
- Retention and export rules must preserve the one-year audit-retention decision while distinguishing evidence integrity requirements from ordinary log retention. Any deletion or archival design requires separate review.

## 6. Acceptance before DDL or verifier implementation

On PostgreSQL 16 and 17, with exact canonical and identity migrations and non-superuser least-privilege roles, prove:

1. New decision rows have complete, typed evidence or an explicitly approved non-verified status; partial verified tuples are rejected.
2. Legacy rows are explicitly `legacy_unverified` and remain unchanged by backfill.
3. The captured `xid8` equals the live top-level transaction and cannot be caller-selected or reused across transactions.
4. Independent implementations match all published V1 preimage and digest vectors byte-for-byte.
5. Payload, signature, header, length, framing-version, and envelope-version mutations are detected or rejected.
6. No parsed/re-serialized representation is used as the digest input.
7. Runtime roles cannot directly insert, update, or delete evidence; evidence cannot be changed after decision creation.
8. Decision, evidence, audit, outbox, challenge consumption, binding, and protected mutation commit or roll back atomically.
9. Injected audit, outbox, trigger, FK, unique-index, and protected-operation failures roll back the complete transaction.
10. The candidate fields introduce no reverse lock edge or implicit lock acquisition after a later lock class.
11. Tests capture backend identity, top-level xid8, relevant locks/blockers, SQLSTATE, and final committed/rollback state.
12. Repeated deterministic acceptance passes against the exact schema checksum on both PostgreSQL major versions.

Fixture-only tests and green CI do not satisfy these requirements.

## 7. Gate disposition

This proposal selects typed decision-row columns and the V1 framing above as the recommended design for reviewer consideration. Neither is an approved production decision until explicitly reviewed against the canonical schema, actual assertion protocol, complete lock graph, and executable acceptance vectors.

Gate A remains OPEN. No SQL, migration, verifier, broker, SECURITY DEFINER API, runtime grant, deployment, release, or merge is authorized by this document.
