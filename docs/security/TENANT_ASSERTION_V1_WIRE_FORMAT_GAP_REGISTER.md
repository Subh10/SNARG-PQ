# Tenant Assertion v1 — Wire-Format Specification Gap Register

**Status:** blocking protocol-definition work item; not an approved wire specification. This document records what the current verifier design actually establishes and what remains undefined. It deliberately does not invent field tags, widths, byte order, string encodings, or signature transport rules.

## 1. Purpose and decision boundary

PR #260 defines the protected transaction-bound verifier and its exact signature-verification message:

`ASCII("SNARG-PQ/TENANT-ASSERTION/v1") || 0x00 || exact_payload_bytes`

A source review uncovered an important earlier artifact omitted from the first version of this register: PR #255 contains an experimental Rust encoder/decoder, a fixed binary `SNARGTID` payload layout, a positive payload/signature vector, parser rejection tests, and a PostgreSQL parser/verifier spike. Therefore, it is not accurate to say that the repository contains no byte-level grammar. It contains a concrete **candidate** grammar. The remaining question is whether that candidate has been formally approved as the normative v1 protocol, and whether its unresolved semantics are safe and interoperable.

PR #255 is a draft design/integration PR, not by itself proof of protocol-owner approval. PR #206 separately proposed deterministic CBOR/COSE_Sign1 as candidates subject to product/security sign-off. These competing artifacts make explicit protocol approval and source-of-truth designation necessary before production implementation.

## 2. Established facts from the current verifier design

The verifier design requires the signed assertion to bind, at minimum, the challenge-bound context and exact operation scope. It explicitly names:

- key ID, used only to look up protected trust material;
- issuer and audience, checked against the protected trust-anchor registry;
- immutable subject and actor class derived by the trusted broker;
- challenge nonce;
- PostgreSQL backend PID;
- top-level PostgreSQL transaction ID;
- exact operation scope;
- tenant/principal context and the v1 compatibility use of `membership_version` to represent the observed tenant authorization epoch.

The verifier accepts original payload bytes, detached signature bytes, and an opaque challenge handle. It obtains the public key and expected issuer/audience constraints from the protected registry. It checks challenge, live backend/transaction context, scope, validity bounds, and one-time use.

These are semantic requirements. PR #255 supplies a candidate byte-level layout, summarized in §2A below; PR #260 itself does not restate or normatively approve that layout.

## 2A. Existing binary v1 candidate in PR #255

The Rust module `crates/snarg-pq-core/src/tenant_assertion_v1.rs` on PR #255 (head `b93ee41aa13cf11b38ac3d8ad531a7693bbd3d60`) defines this fixed-order candidate. All integer fields and string lengths are big-endian:

1. Eight-byte magic `SNARGTID`.
2. One-byte payload version (`1`).
3. One-byte algorithm selector (`1`, mapped by the implementation to Ed25519).
4. `tenant_id`: non-empty UTF-8, `u16` byte length, maximum 128 bytes.
5. `subject_id`: non-empty UTF-8, `u16` byte length, maximum 256 bytes.
6. One-byte actor type (`1` human, `2` service, `3` worker).
7. `issuer`: non-empty UTF-8, `u16` byte length, maximum 128 bytes.
8. `audience`: non-empty UTF-8, `u16` byte length, maximum 128 bytes.
9. `key_id`: non-empty UTF-8, `u16` byte length, maximum 64 bytes.
10. `operation_scope`: non-empty UTF-8, `u16` byte length, maximum 128 bytes.
11. `issued_at`: unsigned 64-bit Unix-seconds value.
12. `expires_at`: unsigned 64-bit Unix-seconds value; expiry must be later than issue time and no more than 60 seconds later.
13. `backend_pid`: unsigned 32-bit value.
14. `transaction_id`: unsigned 64-bit value.
15. `nonce`: exactly 32 bytes.
16. `membership_version`: unsigned 64-bit value.
17. `decision_id`: exactly 16 bytes.

The candidate caps the payload at 939 bytes, rejects empty/oversized/NUL-containing or invalid-UTF-8 strings, invalid actor types, invalid lifetimes, truncation, unsupported version/algorithm bytes, and trailing bytes. The Rust verifier checks a 32-byte Ed25519 public key and a 64-byte detached signature, and verifies the exact domain prefix plus original payload bytes. The test module includes a 199-byte positive payload, public-key and signature hex values, encode/decode round-trip assertions, and negative parser/signature mutations.

**Important status distinction:** these are facts about the PR #255 candidate implementation and its fixtures, not yet a normative approval. The test vector demonstrates internal consistency of that implementation; it does not independently establish cross-language interoperability or protocol-owner sign-off.

### Candidate-specific decisions still requiring approval or correction

- Whether `SNARGTID`, the version byte, and the algorithm byte are the final v1 envelope identity/profile.
- Whether the fixed order and all field limits are normative, including UTF-8 normalization policy (the code validates UTF-8 and NUL but does not define Unicode normalization).
- Whether raw 64-byte Ed25519 signature octets are the canonical detached-signature transport in every API boundary.
- Whether `transaction_id: u64` is an exact, overflow-safe representation of PostgreSQL `xid8`, and how it is mapped to/from `pg_current_xact_id()`; a Rust integer field alone does not settle PostgreSQL xid8 semantics.
- Whether `membership_version` is normatively the tenant-wide authorization epoch for v1, as PR #260's design says, rather than an individual membership version.
- Whether `decision_id` is required, how it is generated, and whether it is a broker decision identifier or a database decision identifier.
- Whether issuer/audience/key-id limits and case/URI comparison semantics match the trust-anchor registry contract.
- Whether the PostgreSQL parser and Rust parser have byte-for-byte parity for every malformed-input boundary. The PR #255 spike is experimental and is not an independent second implementation.
- Whether the PR #206 deterministic-CBOR/COSE_Sign1 proposal is explicitly rejected or superseded. It must not coexist as an alternate interpretation of v1.

## 2B. Candidate comparison — PR #255 binary record vs PR #206 CBOR/COSE

| Decision area | PR #255 fixed-order binary candidate | PR #206 deterministic CBOR / COSE_Sign1 proposal |
|---|---|---|
| Repository evidence | Concrete Rust encoder/decoder, parser tests, positive payload/signature vector, and PostgreSQL experimental parser/verifier work. | Decision-closure proposal only; explicitly says product/security sign-off and cross-language vectors are required. |
| Payload determinism | Explicit field order, fixed integer widths, big-endian integers, and length-prefixed UTF-8 strings are encoded directly in the candidate. | Deterministic CBOR requires a fully specified deterministic-encoding profile and strict duplicate/map-key/indefinite-length handling; PR #206 does not supply the claim map or vectors. |
| Signature shape | Detached Ed25519 signature over domain prefix plus exact payload bytes. | COSE_Sign1 is a signed-message structure that normally carries protected headers, payload representation and signature together; its exact mapping to PR #260's detached-signature API/domain separation is not defined in PR #206. |
| Implementation maturity | More implementation evidence exists, but only as an experimental candidate and not as an independently interoperable normative protocol. | Less implementation evidence in the inspected artifact; no assertion-specific schema, reference implementation, or vectors were supplied there. |
| Main approval work | Confirm field semantics and edge cases; verify PostgreSQL xid8 mapping; approve exact signature transport; obtain independent second implementation. | Define deterministic CBOR profile and claim schema; define COSE protected headers, external AAD/domain separation and payload treatment; reconcile whether signature remains detached; create vectors and independent implementations. |

**Assessment:** PR #255 is the more concrete implementation candidate today; that does not automatically make it the safer or approved protocol. PR #206 is a proposal, not a completed alternative specification. In particular, the COSE_Sign1 envelope must not be assumed interchangeable with the detached-signature contract in PR #260. A protocol owner must make one explicit, versioned selection and document whether the other proposal is rejected or reserved for a future protocol version. Do not combine fields or signature rules from both candidates.

**Suggested review posture (not an approval):** evaluate PR #255 first because it already has a concrete test vector and experimental parser work to audit. Retain it only if the xid8, authorization-epoch, decision-ID, string-canonicality, trust-registry and independent-interoperability gaps are resolved. Otherwise select a newly specified replacement under a new protocol decision/version; do not silently retrofit CBOR/COSE into v1.

## 3. Blocking wire-format decisions

The protocol owner must resolve every item below in a normative specification. “Implementation-defined” or “whatever the serializer emits” is not acceptable.

### 3.1 Payload framing and grammar

- Magic/domain prefix inside the payload, if any, and exact version marker.
- Whether the payload is a fixed ordered record, tagged fields, TLV, or another grammar.
- Field identifiers/tags and assigned numeric values.
- Required, optional, forbidden, and extension fields.
- Exact field order and whether out-of-order fields are rejected.
- Duplicate-field handling; duplicates should be explicitly rejected unless a reviewed rule says otherwise.
- Integer widths, signedness, and byte order for every integer.
- Length-prefix width and byte order for every variable-length field.
- String encoding (including UTF-8 validity, normalization policy, and whether embedded NUL is permitted).
- Whether identifiers are opaque byte strings or text; exact comparison rules.
- Boolean and enumeration encodings.
- Unknown-field and unknown-version behavior.
- Maximum payload size and per-field maximum lengths.
- Truncation, trailing bytes, overflow, and noncanonical encoding behavior.

### 3.2 Semantic claims

For each claim, specify its field name/tag, type, requiredness, maximum length, canonical encoding, and validation rule:

- protocol version;
- key ID;
- issuer;
- audience;
- subject;
- actor class;
- tenant and principal identifiers, if present in the assertion;
- challenge identifier and nonce (or exact challenge binding representation);
- backend PID;
- top-level transaction ID;
- exact operation scope;
- issue-at and expiry timestamps;
- authorization epoch represented by the v1 `membership_version` compatibility field;
- any correlation or decision identifier, if the protocol intends to carry one.

The specification must distinguish fields signed by the broker from values obtained independently from PostgreSQL or the protected trust registry. It must state which values are selectors and which are authenticated claims.

### 3.3 Signature representation

- Confirm Ed25519 as the only v1 signature algorithm; define algorithm agility only through a new reviewed protocol version or explicit algorithm identifier.
- Define detached signature wire representation: raw signature octets or a specified textual/binary wrapper.
- Define exact signature length and rejection behavior for any other length.
- Define whether a signature is carried separately from the payload in every API and storage boundary.
- Define how key ID selects a registry record without allowing caller-selected public-key material.
- State explicitly that the signed message is the exact domain prefix plus original payload bytes, not a parsed/re-serialized representation.

### 3.4 Time and database value semantics

- Timestamp unit, epoch, width, signedness, and byte order.
- Clock source and allowed skew.
- Maximum assertion lifetime and challenge lifetime.
- PostgreSQL PID representation and range checks.
- Exact textual or binary representation of `xid8` in the assertion, including overflow-safe parsing and equality semantics.
- Whether the assertion carries tenant authorization epoch as an integer and its exact width/range.

## 4. Canonical parser and verifier requirements

The normative specification and implementation must agree on:

1. One canonical encoding for each semantic assertion.
2. Reject-on-duplicate, reject-on-unknown-critical-field, reject-on-unsupported-version, and reject-on-noncanonical behavior.
3. Bounds checks before allocation or integer conversion.
4. No silent trimming, normalization, transcoding, default insertion, or repair.
5. Signature verification over the exact original payload bytes.
6. Independent extraction of trust material from the protected registry.
7. Exact comparison of signed challenge, nonce, PID, top-level xid, scope, issuer, audience, subject, actor class, and authorization epoch with trusted values.
8. Fail closed before any protected operation or allow decision.

The parser must expose a structured, typed result only after raw bytes pass complete syntactic and canonical validation. The original byte slice remains the signature and evidence-digest input.

## 5. Required protocol artifacts before production implementation

The protocol owner must publish together:

- explicit approval of the PR #255 candidate or a versioned replacement normative grammar;
- field registry/field semantics and protocol version ownership record;
- approved signature profile and detached-signature transport representation;
- parser rejection and resource-limit rules, including Unicode and xid8 semantics;
- promotion or replacement of the existing PR #255 positive payload/signature vector, with provenance and checksum;
- a complete negative vector corpus covering every field, length, version, malformed-input and signature mutation class;
- a reference encoder/decoder and an independently implemented second encoder/decoder that reproduces every byte;
- reconciliation record explicitly accepting or superseding the PR #206 CBOR/COSE proposal;
- versioned source/specification identifier and compatibility policy.

Vectors must contain exact payload bytes, exact detached-signature bytes, exact signed-message bytes, and expected verification result. Evidence-digest vectors additionally contain the exact digest-framing preimage and SHA-256 output. Signature-verification bytes and evidence-digest bytes must never be conflated.

## 6. Ownership and approval gates

Before calling the format authoritative, record:

- protocol owner and reviewer;
- source-of-truth specification path and version;
- exact reference implementation commit;
- independent implementation commit;
- test-vector corpus version and checksum;
- compatibility and deprecation policy;
- explicit approval of every field encoding and limit.

A code comment, design summary, serializer default, or test fixture is not a normative wire specification.

## 7. Gate disposition

**Current disposition: BLOCKED — candidate grammar exists, normative approval is unproven.**

The repository does contain a detailed binary candidate and one positive vector in PR #255. It also contains a separate CBOR/COSE proposal in PR #206. The inspected artifacts do not establish which proposal the protocol owner has approved as the single normative Tenant Assertion v1 format, nor do they establish independent cross-language conformance or fully settle xid8, Unicode, decision-ID, and authorization-epoch semantics.

Therefore:

- Do not invent or silently select a wire format in the evidence-digest document.
- Do not publish authoritative positive digest vectors yet.
- Do not implement a production parser or broker signer against an assumed grammar.
- Do not add production schema, verifier functions, grants, or deployment changes based on this gap register.

Once the protocol owner explicitly approves or replaces the PR #255 candidate, update the normative protocol specification first, reconcile all semantic gaps, implement an independent second encoder/decoder, and then generate evidence-digest vectors from the approved byte sequence.

Gate A remains OPEN.


## 8. Source reconciliation performed for this revision

- PR #255 (`security/canonical-transaction-bound-identity`) was inspected at head `b93ee41aa13cf11b38ac3d8ad531a7693bbd3d60`; its Rust v1 module and associated integration-plan material establish the binary candidate summarized above.
- PR #260 was inspected; it establishes the protected verifier boundary and exact signature domain prefix, but does not reproduce the full payload grammar.
- PR #206 was inspected; its decision-closure proposal names deterministic CBOR and COSE_Sign1 as candidates requiring product/security sign-off. It is not evidence that this alternative was approved.
- No artifact inspected in this pass records a named protocol owner’s explicit approval selecting one of these alternatives as the normative v1 specification.

This is a source-reconciliation finding, not a protocol approval. Gate A remains OPEN.
