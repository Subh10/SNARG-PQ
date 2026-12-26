# Tenant Assertion v1 — Condition 1: Normative Framing Draft

**Status:** Draft for protocol-owner and independent security review; not approved.  
**Evidence baseline:** PR #255 candidate implementation at branch security/canonical-transaction-bound-identity, source blob 9728bead679200b280fdf5a1560dcf528f49186d.  
**Decision baseline:** PR #255 remains the sole provisional v1 direction. This document narrows Condition 1 only; it does not close Conditions 2–8 or authorize implementation changes.

## 1. Scope and normative posture

This draft describes the candidate's byte framing so reviewers can compare it against one explicit field contract. It is not yet the normative Tenant Assertion v1 specification. Where field meaning or comparison behavior depends on Conditions 2–7, this draft records only the candidate's current wire representation and leaves the semantic decision open.

The payload is a single fixed-order binary structure. All fields listed below are mandatory and occur exactly once. There are no optional fields, extension fields, padding bytes, or alternate field orders in this candidate.

## 2. Primitive encoding rules

- Octets are 8-bit bytes.
- Multi-octet unsigned integers are encoded in network byte order (big-endian).
- A length-prefixed text field is encoded as: unsigned 16-bit big-endian byte length, followed by exactly that many UTF-8 octets.
- Text lengths are measured in UTF-8 octets, not Unicode scalar values, characters, or grapheme clusters.
- The six text fields must be non-empty, must fit their individual maximum byte lengths, must contain valid UTF-8, and must not contain an embedded NUL octet (0x00).
- This framing draft does not select Unicode normalization, case-folding, URI canonicalization, or identifier comparison semantics. Those are Condition 2 decisions. The payload bytes covered by a signature must remain the original bytes; a verifier must not normalize or reserialize them before signature verification.
- Fixed-size byte arrays are copied literally and have no length prefix.
- No terminator is appended to a text field.

## 3. Header

| Order | Width | Required value | Meaning |
|---|---:|---|---|
| 1 | 8 octets | ASCII SNARGTID (53 4e 41 52 47 54 49 44) | Candidate magic |
| 2 | 1 octet | 0x01 | Payload format version 1 |
| 3 | 1 octet | 0x01 | Algorithm selector 1; candidate implementation maps this to Ed25519 |

The algorithm selector identifies the candidate signature algorithm; the detached signature is not embedded in this payload. Signature transport and exact signed-message construction are Condition 3, not defined by this framing table.

Any other magic, payload version, or algorithm selector is rejected. No fallback parser or format guessing is permitted.

## 4. Ordered payload field table

Fields appear in exactly this order after the 10-octet header.

| Order | Field | Wire representation | Candidate constraint |
|---:|---|---|---|
| 1 | tenant_id | u16 byte length + UTF-8 octets | 1–128 octets |
| 2 | subject_id | u16 byte length + UTF-8 octets | 1–256 octets |
| 3 | actor_type | u8 | 1 = human; 2 = service; 3 = worker |
| 4 | issuer | u16 byte length + UTF-8 octets | 1–128 octets |
| 5 | audience | u16 byte length + UTF-8 octets | 1–128 octets |
| 6 | key_id | u16 byte length + UTF-8 octets | 1–64 octets |
| 7 | operation_scope | u16 byte length + UTF-8 octets | 1–128 octets |
| 8 | issued_at | u64 | Unsigned Unix time in seconds |
| 9 | expires_at | u64 | Unsigned Unix time in seconds; greater than issued_at, no more than 60 seconds later |
| 10 | backend_pid | u32 | PostgreSQL backend process identifier representation |
| 11 | transaction_id | u64 | Candidate representation of transaction identity; exact PostgreSQL xid8 mapping is Condition 4 |
| 12 | nonce | 32 octets | Fixed-size challenge nonce |
| 13 | membership_version | u64 | Legacy wire-slot name; intended tenant authorization epoch semantics remain Condition 5 |
| 14 | decision_id | 16 octets | Fixed-size identifier; lifecycle and semantic meaning remain Condition 6 |

The integer widths above are exact. There is no implicit signed representation. In particular, transaction_id and membership_version are encoded as unsigned 64-bit big-endian integers. Their interoperable storage and semantic ranges are not settled by this framing draft.

## 5. Length and structural bounds

The six length-prefixed text fields have maximum byte lengths of 128, 256, 128, 128, 64, and 128 respectively.

- Header: 10 octets.
- Six text-field length prefixes: 12 octets total.
- Maximum text bytes: 832 octets.
- Actor type: 1 octet.
- Two timestamps: 16 octets.
- Backend PID: 4 octets.
- Transaction ID: 8 octets.
- Nonce: 32 octets.
- Authorization-epoch compatibility slot: 8 octets.
- Decision-reference slot: 16 octets.

**Maximum payload length: 939 octets.**

The minimum structurally valid payload, using one-octet values for all six text fields and otherwise valid fixed-width fields, is 113 octets. The minimum is a structural bound only; semantic validity still depends on the field rules above and the unresolved conditions.

A decoder must reject a payload longer than 939 octets before accepting it. Every length prefix must be checked against its field-specific bound before the corresponding bytes are consumed. Length arithmetic and cursor advancement must be checked for overflow and truncation.

## 6. Lifetime rule

The candidate requires:

- expires_at > issued_at; and
- expires_at - issued_at <= 60.

The subtraction is evaluated only after establishing that expiry is greater than issue time, avoiding unsigned underflow. Equal timestamps, expiry before issue, and lifetimes longer than 60 seconds are rejected.

This is a payload consistency bound. It does not define clock-skew allowance, trusted clock source, challenge expiry enforcement, or whether the verifier compares current time at challenge issuance or authorization. Those belong in the broader verifier and protocol contract.

## 7. End-of-payload and rejection rules

A payload is exactly one complete structure. A decoder must reject:

- fewer than the bytes required for any field (truncation);
- incorrect magic;
- unsupported payload version or algorithm selector;
- zero-length or over-limit text fields;
- embedded NUL in a text field;
- invalid UTF-8;
- actor type values outside 1, 2, and 3;
- expiry not strictly later than issue time;
- lifetime greater than 60 seconds;
- payload length greater than 939 octets;
- any trailing octets after the final 16-octet field.

No trailing bytes are ignored. No unknown fields are skipped. No default values are synthesized for missing fields. No alternate integer byte order, length encoding, or field order is accepted.

The current Rust candidate exposes implementation error variants such as Truncated, InvalidMagic, UnsupportedVersionOrAlgorithm, InvalidString, InvalidUtf8, InvalidActorType, InvalidLifetime, PayloadTooLarge, and TrailingBytes. This draft specifies rejection behavior, not a cross-language requirement to reproduce Rust enum names or internal error messages.

## 8. Signature boundary — cross-reference only

The candidate stores no signature or public key inside the payload. PR #255's verifier accepts a separate 32-octet public key and 64-octet detached Ed25519 signature and verifies a domain-prefixed message. The exact API and transport contract remains Condition 3 and must be resolved in its own normative section. This framing draft must not be read as approving any HTTP, JSON, base64, hex, or message-queue encoding.

## 9. Candidate conformance vectors and review checklist

The current PR #255 source contains one positive 199-octet payload fixture and tests for selected malformed cases. That is implementation evidence, not a complete normative corpus.

Condition 1 review must add or require cases for:

- exact header bytes and unsupported magic/version/algorithm;
- each field in the specified order, including field-boundary offsets for a variable-length parser;
- every text field at minimum, maximum, and maximum-plus-one byte lengths;
- u16 length-prefix byte order and representative values above 255;
- truncation at every fixed-width field and within every length-prefixed field;
- payload lengths 112, 113, 939, and 940 octets, with semantic validity distinguished from structural length;
- actor values 0, 1, 2, 3, and 4;
- issue/expiry equality, reversed order, exactly 60 seconds, and 61 seconds;
- trailing octets after the final field;
- integer byte-order vectors for u32 and u64 fields.

Conditions 2–7 add the semantic and cross-boundary cases that cannot be settled by framing alone. Condition 8 requires independent implementation and differential execution of the final corpus.

## 10. Open questions explicitly not closed here

1. Condition 2: per-field text grammar, normalization, exact comparison, and URI semantics.
2. Condition 3: normative signature API and any external textual transport.
3. Condition 4: exact overflow-safe mapping between the u64 wire slot and PostgreSQL xid8.
4. Condition 5: normative tenant authorization epoch meaning and range for membership_version.
5. Condition 6: creator, namespace, uniqueness, retry, and lifecycle semantics for the 16-octet decision_id slot.
6. Condition 7: trust-registry constraints and exact issuer/audience/key-ID matching.
7. Condition 8: independent encoder/decoder, language-neutral corpus, and differential CI evidence.

**Condition 1 status: DRAFTED FOR REVIEW — NOT CLOSED.** No normative protocol approval, production implementation, schema change, migration, grants, deployment, release, or merge is authorized.


## 11. Source-to-draft review record — 2026-12-26

Compared this draft against PR #255 source file `crates/snarg-pq-core/src/tenant_assertion_v1.rs` at blob `9728bead679200b280fdf5a1560dcf528f49186d`.

**Review result: no framing mismatch found in the inspected source.**

- Header: source writes and reads the 8-octet `SNARGTID` magic, version byte `0x01`, and algorithm byte `0x01`.
- Text fields: source encodes and decodes exactly six u16-BE length-prefixed UTF-8 fields in the documented order, with the documented per-field byte limits; it rejects empty, over-limit, NUL-containing, and invalid UTF-8 values.
- Actor and fixed-width fields: source order and widths match the table; integer fields use big-endian conversions, and nonce/decision identifier are fixed 32-/16-octet arrays.
- Lifetime and termination: source enforces expiry strictly after issue and a maximum 60-second interval; decoder rejects truncation and trailing bytes.
- Structural bounds: the field widths and limits in the source yield 113 octets minimum and 939 maximum. The source enforces the 939-octet upper bound and its maximum-field test reaches exactly 939 octets.

**Conformance-test gap:** the inspected tests do not include a dedicated minimum-length 113-octet valid payload vector. They also do not provide a complete independent field-boundary and integer-endianness corpus. The review checklist in Section 9 remains required; the 113-octet case must be added to the corpus before Condition 1 can close.

This is a source-to-draft consistency review only. It does not establish independent implementation conformance, close Condition 1, approve the normative protocol, or authorize production code changes.


## 12. Draft language-neutral framing corpus

A machine-readable draft corpus is maintained at:

`docs/security/vectors/TENANT_ASSERTION_V1_CONDITION_1_FRAMING_VECTORS_DRAFT.json`

It includes an exact 113-octet minimum structural payload, a reproducible 939-octet maximum construction, 112-/940-octet rejection cases, actor and lifetime boundaries, text-field byte-boundary matrices, and unsigned big-endian u16/u32/u64 vectors (including u16 255/256 and u64 values above the signed-i64 boundary).

The minimum vector is intentionally labelled **framing-only**. Its all-zero 16-octet decision identifier exercises the current parser's framing behavior; it does not decide the unresolved Condition 6 zero-value policy. No signature is supplied for that vector, and it does not close Condition 3.

The corpus is a draft specification of test inputs and expected framing outcomes, not evidence that a second implementation has executed them. Condition 8 still requires an independently authored encoder/decoder, bidirectional cross-decoding, differential acceptance/rejection results, and reproducible CI evidence. Conditions 2 and 4–7 continue to own semantic constraints that cannot be inferred from this framing corpus.

**Condition 1 status remains DRAFTED FOR REVIEW — NOT CLOSED.**
