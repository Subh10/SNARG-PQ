# Tenant Assertion v1 — Wire-Format Specification Gap Register

**Status:** blocking protocol-definition work item; not an approved wire specification. This document records what the current verifier design actually establishes and what remains undefined. It deliberately does not invent field tags, widths, byte order, string encodings, or signature transport rules.

## 1. Purpose and decision boundary

PR #260 defines a protected transaction-bound verifier and refers to a canonical binary Tenant Assertion v1 payload. It specifies the signature-verification message:

`ASCII("SNARG-PQ/TENANT-ASSERTION/v1") || 0x00 || exact_payload_bytes`

The signature algorithm is Ed25519 and the signature is detached. The verifier must verify the exact original payload bytes; it must not reconstruct the signed message from parsed claims.

That establishes the cryptographic input boundary, but not enough for independent implementations to encode and decode the payload interoperably. This register is a prerequisite to an authoritative protocol specification and published digest vectors.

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

These are semantic requirements. They do not establish a byte-level field layout.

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

## 5. Required protocol artifacts before implementation

The protocol owner must publish together:

- normative Tenant Assertion v1 binary grammar;
- field registry with stable tags and semantics;
- signature profile and detached-signature representation;
- parser rejection and resource-limit rules;
- at least one complete positive payload/signature test vector;
- negative vectors for every field, length, version, canonicality, duplicate, truncation, trailing-byte, and signature mutation class;
- reference encoder and decoder;
- independently implemented second encoder/decoder that reproduces every byte;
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

**Current disposition: BLOCKED — insufficient wire-level definition.**

The current repository design establishes Ed25519, the signed-message domain prefix, detached-signature semantics, and required transaction/challenge claims. It does not establish the complete binary payload grammar or detached-signature transport encoding.

Therefore:

- Do not invent or silently select a wire format in the evidence-digest document.
- Do not publish authoritative positive digest vectors yet.
- Do not implement a production parser or broker signer against an assumed grammar.
- Do not add production schema, verifier functions, grants, or deployment changes based on this gap register.

Once the protocol owner supplies or approves the missing wire decisions, update the normative protocol specification first, implement two independent encoders/decoders, and then generate the evidence-digest vectors.

Gate A remains OPEN.
