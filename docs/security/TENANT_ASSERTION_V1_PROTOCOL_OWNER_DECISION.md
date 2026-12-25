# Tenant Assertion v1 — Protocol Owner Decision Record

**Status:** Option A provisionally selected by the project owner, subject to all nine conditions in §3 and independent security review. Condition 9 disposition accepted by the project owner: PR #255 remains the sole provisional v1 direction; deterministic CBOR/COSE is reserved only as a possible separately versioned future protocol. This is a direction decision only—not normative protocol approval or production authorization.

## 1. Decision required

Select exactly one disposition for the v1 wire format:

- [x] **A — Provisionally proceed with the PR #255 fixed-order binary candidate**, subject to the mandatory conditions in §3 and independent security review. This does not approve the normative wire specification.
- [ ] **B — Reject the PR #255 candidate and commission a new, versioned normative specification.**
- [ ] **C — Adopt a different explicitly identified candidate** (attach its complete normative specification, reference implementation, vectors, and independent implementation).

Do not select both the binary candidate and the PR #206 CBOR/COSE proposal as alternate interpretations of v1. If CBOR/COSE is desired, specify whether it replaces v1 before approval or is reserved for a separately versioned future protocol.

## 2. Candidate evidence considered

### PR #255 — fixed-order binary candidate

- Rust encoder/decoder and parser tests in `crates/snarg-pq-core/src/tenant_assertion_v1.rs`.
- Candidate framing begins with `SNARGTID`, followed by version and algorithm bytes.
- Fixed-order fields, big-endian integer/length encodings, UTF-8 strings, transaction context, nonce, authorization-epoch compatibility field, and decision identifier.
- Includes an internal positive payload/signature test vector and experimental PostgreSQL parser/verifier work.
- Evidence is implementation-level and internally testable; it is not, by itself, normative approval or independent interoperability proof.

Reference PR: https://github.com/Subh10/SNARG-PQ/pull/255

### PR #206 — deterministic CBOR / COSE_Sign1 proposal

- Proposes deterministic CBOR and COSE_Sign1 as candidates.
- The inspected proposal does not supply a complete assertion claim schema, canonical profile, reference implementation, or complete vectors.
- COSE_Sign1 must be reconciled explicitly with PR #260's detached-signature API and exact signed-message domain prefix; they must not be assumed interchangeable.

Reference PR: https://github.com/Subh10/SNARG-PQ/pull/206

### Governing verifier contract

PR #260 requires signature verification over the exact original payload bytes with:

`ASCII("SNARG-PQ/TENANT-ASSERTION/v1") || 0x00 || exact_payload_bytes`

The verifier accepts original payload bytes, detached signature bytes, and an opaque challenge handle; trust material and expected issuer/audience constraints come from the protected registry. The verifier binds the assertion to the challenge, nonce, backend PID, top-level transaction identity, exact operation scope, actor/subject context, and tenant authorization epoch.

Reference PR: https://github.com/Subh10/SNARG-PQ/pull/260

## 3. Mandatory conditions before adopting PR #255

The protocol owner and reviewers must resolve and record each item. A selection of candidate A without these resolutions is not production approval.

1. **Normative framing:** confirm the magic, version, algorithm identifier, fixed field order, required/optional fields, and rejection of trailing or noncanonical bytes.
2. **Text canonicality:** define UTF-8 and Unicode normalization policy, NUL handling, identifier opacity, and exact issuer/audience/key-ID comparison rules.
3. **Signature transport:** confirm raw 64-byte Ed25519 detached-signature octets at every API boundary and preserve exact-byte domain-separated verification.
4. **PostgreSQL transaction identity:** define an exact, overflow-safe mapping between the candidate's unsigned 64-bit transaction field and PostgreSQL `xid8`, including parsing and equality semantics.
5. **Authorization epoch:** confirm that the v1 `membership_version` compatibility field means the tenant-wide authorization epoch, not an individual membership-row version.
6. **Decision identifier:** define whether `decision_id` is required, who creates it, and whether it identifies a broker decision or a database authorization decision.
7. **Trust registry alignment:** reconcile issuer, audience, and key-ID length and comparison semantics with the protected trust-anchor registry and key lifecycle.
8. **Independent conformance:** require an independently implemented encoder/decoder to reproduce the approved bytes and pass the same positive and negative corpus; the current Rust/PostgreSQL spike is not independent proof.
9. **Alternative disposition:** explicitly reject/supersede PR #206 for v1 or reserve it for a separately versioned protocol. No mixed or dual v1 interpretation.

### Condition 2 — UTF-8 and Unicode canonicality analysis (proposed; not yet approved)

The PR #255 Rust codec currently:
- accepts any non-empty, valid UTF-8 byte sequence within each field's byte limit;
- rejects embedded NUL bytes;
- preserves the original UTF-8 bytes during encoding/decoding;
- performs no Unicode normalization, case folding, URI normalization, or identifier-specific validation.

Therefore two visually or canonically equivalent Unicode strings can remain distinct byte strings and may resolve differently in upstream identity/trust systems. The current parser is deterministic at the byte level, but the semantic comparison policy is not yet specified.

**Required protocol-owner decision:**

1. Define each field as either an opaque, case-sensitive identifier compared by exact UTF-8 octets, or a typed value with a separately specified canonical grammar.
2. Do not silently normalize after signature verification or re-serialize claims to verify signatures. The signature always covers the original payload bytes.
3. For issuer and audience, specify exact URI/string comparison rules, including scheme/host case, percent-encoding, trailing slash, Unicode/IDNA handling, and whether comparison is exact bytes or a canonical URI profile. The trust registry and broker must implement the same rule.
4. For key ID and operation scope, strongly consider an ASCII-only restricted grammar to avoid Unicode confusables and ambiguous normalization. If Unicode is retained, define a versioned normalization profile and reject non-normalized input rather than silently rewriting it.
5. For tenant ID and subject ID, decide whether the canonical authority system treats them as opaque case-sensitive UTF-8 identifiers or requires an upstream canonical form. Their exact bytes must map unambiguously to the same principal/tenant records in the broker and database.
6. Preserve the existing NUL rejection and byte-length limits, and explicitly state that limits are measured in UTF-8 octets, not Unicode code points or grapheme clusters.

**Conformance cases required:** ASCII boundary values; multi-byte UTF-8 at each byte limit; malformed, overlong, surrogate and out-of-range UTF-8 encodings; embedded NUL; NFC/NFD pairs; combining marks; case variants; visually confusable characters; URI host/scheme case and percent-encoding variants; trailing slash variants; and byte-for-byte equality across Rust, broker and PostgreSQL. The suite must assert both accepted bytes and the exact comparison outcome for each typed field.

**Current status:** parser behavior is known, but the semantic canonicality and comparison profile is undecided. Condition 2 remains OPEN and blocks normative v1 approval.

### Condition 3 — Detached Ed25519 signature transport analysis (proposed; not yet approved)

The inspected PR #255 Rust verifier defines `SIGNATURE_LEN = 64`, accepts the signature as a byte slice, rejects any length other than 64, and verifies Ed25519 over the exact byte sequence `DOMAIN || payload`. Its positive fixture stores the signature as hexadecimal test text, decodes that fixture to 64 octets, and passes those octets to the verifier. Hexadecimal is therefore a test-vector presentation, not evidence that production transport is hex.

PR #260's verifier contract likewise names detached signature bytes as a separate verifier input and requires exact original payload bytes with the domain prefix. It does not define an HTTP/JSON/base64 transport envelope. The current evidence supports a raw 64-octet cryptographic API contract, but not a fully specified cross-service transport encoding.

**Proposed normative separation:**

1. At the signer/verifier cryptographic API boundary, the signature is exactly 64 raw Ed25519 octets. It is not part of the assertion payload, not a COSE envelope, and not a DER-encoded signature.
2. The signed message is exactly the 29-byte ASCII domain separator `SNARG-PQ/TENANT-ASSERTION/v1\0` followed by the exact payload octets. No length prefix, JSON serialization, newline, text encoding, or re-encoding is inserted into this signed message.
3. The public key is exactly 32 raw Ed25519 public-key octets at the primitive boundary. Production trust-anchor lookup supplies it; a request caller must not choose it.
4. If an HTTP/JSON broker API needs textual transport, the protocol must separately select one canonical encoding (recommended candidate: unpadded base64url for both payload and signature, with strict alphabet/padding/length validation) and publish exact examples. Decoding must produce the original octet strings; signature verification still uses the decoded original payload bytes. Do not mix hex, standard base64, base64url, padded and unpadded forms as accepted aliases.
5. The broker-to-database interface should pass byte arrays/binary parameters, not a textual signature that is reinterpreted by SQL. If an intermediate message queue requires text, its encoding and maximum lengths must be specified and tested independently.
6. Negative tests must reject 63- and 65-byte signatures, altered signature octets, DER-wrapped signatures, accidental payload/signature concatenation, wrong domain separator, altered payload, and noncanonical textual encodings at any textual boundary.

**Required conformance evidence:** publish payload, 32-byte public key, and 64-byte signature as separate exact octet vectors; include a textual transport vector only if a textual transport is normative. Demonstrate byte-for-byte equality from broker serialization through database function arguments, and verify that the database primitive receives exactly 64 signature octets and the original payload without reconstruction.

**Current status:** raw detached Ed25519 octets and exact-byte domain-separated verification are evidenced by the Rust candidate and PR #260 design. Production transport encoding (if text is used) remains unspecified. Condition 3 remains OPEN pending protocol-owner selection and cross-boundary vectors.

### Condition 4 — PostgreSQL `xid8` mapping analysis (proposed; not yet approved)

The PR #255 field is an unsigned 64-bit integer encoded as eight big-endian bytes. PostgreSQL's `pg_current_xact_id()` returns the top-level transaction ID as `xid8`; PostgreSQL documents `xid8` as a 64-bit full transaction ID that includes the 32-bit wraparound epoch and does not wrap during an installation's lifetime. The function also returns the top-level transaction ID when called inside a subtransaction. See the PostgreSQL 16 and 17 transaction-ID documentation.

**Proposed canonical mapping for review:**

1. The trusted challenge-issuance function obtains the value from `pg_current_xact_id()` on the same pinned backend and top-level transaction that will perform the protected operation. This intentionally assigns an XID if one has not yet been assigned; do not substitute `pg_current_xact_id_if_assigned()` if the protocol requires an unconditional transaction binding.
2. At the broker boundary, represent the `xid8` value as its canonical unsigned decimal string, never as a JavaScript/JSON floating-point number or signed 64-bit `bigint`. Parse that decimal string with checked unsigned-64-bit parsing.
3. Serialize the resulting value into the assertion's existing `transaction_id` field as exactly eight unsigned big-endian bytes.
4. In the trusted verifier, decode those eight bytes as an unsigned 64-bit value and compare it to the live `pg_current_xact_id()` using a conversion path proven to preserve the complete unsigned range. Do not cast through signed SQL `bigint`, a 32-bit `xid`, or a floating-point representation. If the implementation uses canonical decimal text as the bridge, require PostgreSQL's `xid8` output and Rust's unsigned decimal formatting to match exactly and reject non-canonical decimal input.
5. Keep the challenge's stored transaction identity in native `xid8` form where possible; the wire field is only its transport representation. Backend PID remains a separate binding component.

This is a proposed mapping, not a verified PostgreSQL cast recipe. Before approval, implement a disposable PG16/PG17 proof that exercises low values, values around the 32-bit XID wrap boundary (epoch transition), values above signed `i64::MAX` where the server can represent them in test fixtures or a controlled conversion unit test, maximum unsigned values at the codec boundary, subtransaction calls, and equality/mismatch cases. Prove that no signed narrowing, epoch truncation, precision loss, or alternate textual spelling is accepted. The test must use the exact production conversion functions on both broker and verifier sides.

**Current status:** mapping strategy proposed for review; no PG16/PG17 conversion proof yet. Condition 4 remains OPEN and blocks normative v1 approval.

### Condition 5 — Tenant-wide authorization epoch semantics (proposed; not yet approved)

The PR #255 wire field is named `membership_version: u64`. That name is misleading if interpreted as a version belonging to one membership row. The canonical authority schema instead defines `snarg_control.tenant_authority_state.authorization_epoch` as a positive tenant-scoped counter (PostgreSQL `bigint`, initially 1). Its trigger design increments the counter for tenant changes, principal status changes affecting a principal's tenant memberships, membership insert/update/delete, and membership-role insert/update/delete. Role/permission catalogue changes are tracked separately by `catalogue_state.catalogue_version`.

**Proposed protocol-owner decision:**

1. Retain the existing v1 wire slot and its eight-byte unsigned big-endian representation for compatibility, but normatively rename its semantic meaning to **tenant authorization epoch**. `membership_version` is a legacy field name only; it never means a membership-row version.
2. The epoch is scoped to exactly one `tenant_id`. The challenge/broker must obtain it from canonical tenant authority state for that tenant; the assertion must not let the caller choose or increment it.
3. During authorization, the trusted verifier/authority path must compare the signed epoch to the current canonical tenant epoch while holding the complete required lock set through the protected transaction. A mismatch is stale authorization context and must fail closed; it must not be silently refreshed or treated as a per-membership fallback.
4. Catalogue changes remain represented by the separate catalogue version and its own locking/validation contract. Do not overload this field with catalogue state, principal version, membership-row version, or a global system epoch.
5. Because PostgreSQL `bigint` is signed while the wire field is unsigned u64, define the interoperable range as `1..=i64::MAX` for the current schema. Reject zero and values above PostgreSQL `bigint` maximum; do not cast through floating point or wrap. A future full-u64 storage range requires an explicit versioned decision.
6. An increment that would exceed `i64::MAX` must abort the source mutation and transaction atomically. It must never wrap or reuse an earlier epoch.
7. Verify that every authorization-relevant mutation path increments the tenant epoch as intended, including multi-tenant principal changes and membership moves; reconcile trigger increments, controlled provisioning, revocation, and lock acquisition to avoid missed or duplicate semantic changes.

**Required tests:** independent epochs for two tenants; a principal in multiple tenants; membership insert/update/delete; role grant/revoke; tenant policy/status mutation; principal status mutation; membership transfer; concurrent mutation versus assertion verification in both winner orders; stale-epoch rejection; catalogue-only mutation changing catalogue version but not tenant epoch; zero, maximum, maximum-plus-one and increment-overflow behavior; PostgreSQL 16/17 parity.

**Current status:** the canonical schema provides a tenant-scoped `authorization_epoch` and trigger-based increments, while PR #255 carries the value in a field named `membership_version`. The proposed semantic mapping is clear, but complete mutation-path coverage, concurrency proof, wire/storage range conformance, and normative owner approval remain outstanding. Condition 5 remains OPEN.

### Condition 6 — Decision identifier semantics and lifecycle (proposed; not yet approved)

The PR #255 candidate encodes `decision_id` as a required fixed 16-byte field. Its Rust type is `[u8; 16]`, so the current wire format does not support omission. The fixture supplies a sample 16-byte value, but the codec does not define its creator, namespace, uniqueness scope, zero-value policy, retry behavior, or relationship to the database authorization decision.

The canonical authority schema currently uses a different identifier: `snarg_control.authorization_decisions.decision_id` is a PostgreSQL `bigint GENERATED ALWAYS AS IDENTITY` primary key created by the database when the authorization decision row is inserted. It is not a 16-byte value and cannot be the source of a field that the broker must sign before database verification/authorization. The schema separately has a textual `correlation_id`. PR #260's verifier design does not currently assign the assertion's 16-byte field a lifecycle or equate it to the database-generated decision key.

**Proposed protocol-owner decision:**

1. Keep the 16-byte field required in v1 for fixed-layout compatibility, but define it as a **broker-generated authorization-attempt reference** (not the final database authorization decision ID). Rename its semantic label in the normative specification to `broker_decision_ref` or `authorization_attempt_id`; `decision_id` is a legacy wire-slot name only.
2. The trusted broker generates a cryptographically random 128-bit value for each newly issued challenge/assertion attempt, before signing. The broker must not accept this value from an untrusted caller. Require a nonzero value.
3. The value identifies the broker's signed authorization attempt / assertion instance. It does not mean the request was allowed, does not grant authority, is not a permission decision, and must not be used as a substitute for challenge ID, nonce, correlation ID, or database decision primary key.
4. The database authorization function creates its own canonical `authorization_decisions.decision_id` (currently bigint identity) when it records the allow/deny outcome. If durable linkage is required, persist the 16-byte broker reference as a separately typed evidence attribute on that decision row in a future reviewed migration, and preserve the database-generated ID as the canonical decision-row key. Do not cast, truncate, hash-to-fit, or otherwise coerce one identifier into the other.
5. The broker reference must be covered by the assertion signature and immutable once signed. A retry that creates a new challenge/assertion gets a new reference; retransmission of the same signed assertion within the same challenge retains the same reference and is still subject to single-use challenge enforcement. The database must not treat this field alone as replay protection or idempotency authorization.
6. Define uniqueness and retention scope in the normative spec. At minimum, require uniqueness within the broker's issuer namespace and retain the issuer/key context needed to disambiguate it. Cross-issuer global uniqueness must not be assumed unless explicitly enforced.
7. If the project does not want a broker-generated attempt reference, do not silently reinterpret the slot as the database decision ID. Select a replacement v1 field semantics before normative approval; changing field width/order requires a new wire version.

**Required tests:** zero and nonzero 16-byte values; independent broker-generated vectors; same-attempt retransmission; new-attempt retry; two issuers producing the same 16-byte value without namespace collision; signed-byte tampering; challenge replay rejection independent of the identifier; linkage to a database-generated bigint decision row without coercion; rollback leaves neither decision nor durable linkage; allow and deny outcomes each produce their own database decision row.

**Current status:** the wire slot is required and 16 bytes, while the canonical database decision primary key is a separately generated bigint. No inspected design establishes a broker decision lifecycle or durable linkage. The proposed broker-generated attempt-reference interpretation resolves the type/lifecycle mismatch as a candidate direction, but it is not owner-approved and requires normative wording, evidence-schema alignment, and tests. Condition 6 remains OPEN.

## 4. Required approval metadata

Complete this section only when the responsible people have actually reviewed and approved the normative specification.

- **Decision:** [A / B / C]
- **Protocol owner:** [name or accountable role]
- **Security reviewer:** [name or accountable role]
- **Product reviewer:** [name or accountable role]
- **Normative specification path and version:** [path + version]
- **Reference implementation repository/commit:** [immutable commit]
- **Independent implementation repository/commit:** [immutable commit]
- **Positive/negative vector corpus version and checksum:** [version + checksum]
- **PR #206 disposition:** [rejected for v1 / superseded / reserved for version … / other]
- **Approval date:** [YYYY-MM-DD]
- **Outstanding exceptions:** [none, or enumerate with owner and expiry]

## 5. Decision consequences

- Until this record and the normative specification are approved, PR #255 remains a candidate, not the production protocol.
- If option B or C is selected, publish the replacement specification and version policy before changing production-facing parser or signer code.
- Only after the normative format and independent conformance corpus are approved should the evidence-digest document publish authoritative digest vectors.
- This record does not authorize production parser/signer changes, schema changes, migrations, grants, deployment, release, or merge.

## 6. Current disposition

**PROVISIONAL DIRECTION: OPTION A SELECTED.** The project owner approved continuing with the PR #255 binary candidate, conditional on resolution of all nine items in §3 and independent security review. This does not constitute final normative protocol approval. The protocol owner/security reviewers must still complete §4 against the normative specification and conformance corpus.

Gate A remains OPEN. No production parser/signer, schema, migration, grants, deployment, release, or merge is authorized by this provisional direction.


### Condition 7 — trust-registry alignment analysis (proposed; not yet approved)

The PR #255 codec establishes byte-level field limits, but the inspected trust design does not yet define a concrete registry schema or a complete comparison profile.

**Observed candidate behavior in PR #255:**

- issuer: non-empty valid UTF-8, maximum 128 UTF-8 octets.
- audience: non-empty valid UTF-8, maximum 128 UTF-8 octets.
- key_id: non-empty valid UTF-8, maximum 64 UTF-8 octets.
- The codec rejects embedded NUL and preserves supplied bytes. It does not normalize Unicode, fold case, canonicalize URIs, or apply a field-specific character grammar.
- Encoder and decoder enforce the same respective byte limits.

**Observed trust-boundary design in PR #260:**

- The verifier obtains the public key and expected issuer/audience constraints from a protected trust-anchor registry.
- It resolves the assertion's key ID against that registry, then validates the signed issuer and audience against the selected registry record.
- Key IDs are lookup selectors only; they do not establish trust.
- Registry records are expected to carry key lifecycle state and validity intervals, with privileged control-plane updates and no ordinary runtime mutation.
- The design leaves unresolved whether issuer/audience constraints are per-key or per-issuer, rotation overlap, and emergency-revocation propagation.

**Schema and implementation gap:**

- The inspected canonical migration 0001_canonical_authority.sql creates no trust-anchor table or snarg_identity registry schema.
- PR #260 describes the registry conceptually but does not provide concrete column types, uniqueness constraints, byte-length checks, or exact comparison semantics.
- PR #258's provider/bootstrap tests establish an isolated Ed25519 primitive and ownership boundary. They do not implement or validate registry lookup, issuer/audience matching, key-ID uniqueness, rotation, or revocation.
- Consequently, no existing registry can currently be said to match the PR #255 field limits. The limits below are a proposed alignment requirement for a future reviewed registry migration, not a description of deployed DDL.

**Proposed alignment contract for protocol-owner review:**

1. Keep the v1 wire limits unchanged: issuer 1–128 UTF-8 octets, audience 1–128 UTF-8 octets, and key ID 1–64 UTF-8 octets. Registry constraints must use octet-length checks, not character-count limits, so wire and database enforce the same maximum.
2. For v1, treat issuer and audience as exact, case-sensitive UTF-8 byte strings configured by the trusted broker and registry. Do not silently apply URI normalization, Unicode normalization, case folding, percent-decoding, or trailing-slash rewriting at any stage. If URI-semantic equivalence is required, define a versioned canonical URI profile and matching vectors before approval; do not leave behavior to library defaults.
3. Restrict key IDs to a documented ASCII identifier grammar (candidate: [A-Za-z0-9][A-Za-z0-9._:-]{0,63}), with exact byte comparison. This avoids Unicode confusables and keeps the 64-octet maximum straightforward. This grammar is a proposal, not current codec behavior; parser and registry must both enforce it before it becomes normative.
4. Make each registry record bind one key ID to one public key, one exact issuer value, and one exact audience value (or an explicitly enumerated audience set with a defined exact-match rule). Prefer registry-enforced uniqueness of key ID across the registry for v1 so lookup is unambiguous; if issuer-scoped key IDs are required instead, define the exact composite lookup and prove it cannot select an unintended key. Do not treat a caller-supplied issuer or audience as trusted lookup authority.
5. Resolve key ID only to a candidate registry record. Require the record to be active and within its validity interval, verify the signature with its public key over the exact original payload bytes, and then require exact equality of the signed issuer and audience to the record's constraints. Unknown, ambiguous, inactive, expired, not-yet-valid, or revoked keys fail closed.
6. Define key rotation as distinct key IDs with explicit activation/retirement windows. Define whether old keys remain valid for already-issued short-lived assertions, how emergency revocation overrides overlap, and how the verifier's trust-anchor row lock/revocation lock is retained through the top-level transaction. A successful signature must not race a revocation that should invalidate it.
7. Keep private keys outside PostgreSQL. Registry writes and key lifecycle transitions remain privileged, audited control-plane operations; application/runtime roles must not create, update, revoke, or enumerate trust anchors. Persist only the minimum key identifier and verification evidence needed for audit, subject to the separate evidence-retention design.

**Required conformance and lifecycle tests:**

- Exact accepted/rejected byte lengths at 0, 1, maximum, and maximum-plus-one for issuer, audience, and key ID; include multi-byte UTF-8 to prove octet counting.
- Invalid UTF-8, embedded NUL, NFC/NFD variants, case variants, URI scheme/host case, percent-encoding, and trailing-slash variants; assert exact comparison results rather than merely parser success.
- Key IDs at grammar boundaries, non-ASCII/confusable characters, duplicate IDs, unknown IDs, and any proposed composite-key lookup behavior.
- A valid signature with matching key/issuer/audience; wrong issuer, wrong audience, wrong key, altered key ID, ambiguous registry result, and caller attempts to supply trust material all fail closed.
- Active, not-yet-valid, expired, retired, and emergency-revoked keys; overlapping rotation windows; concurrent verification versus revocation in both winner orders, proving the trust-anchor lock is held through transaction end.
- PostgreSQL 16/17 parity, registry uniqueness/check constraints, and least-privilege denial of runtime registry reads/writes.

**Current status:** PR #255 supplies the three field byte limits and exact-byte parser behavior. PR #260 supplies the conceptual trusted-registry boundary and key lifecycle requirements, but leaves comparison, uniqueness, rotation, and revocation details open. The canonical migration has no registry table, and PR #258 does not close that gap. Condition 7 remains OPEN and blocks normative v1 approval. The proposed exact-match and ASCII key-ID rules require protocol-owner and independent security review before adoption.


### Condition 8 — independent conformance analysis (proposed; not yet approved)

**What exists in the reference candidate:**

- PR #255 contains one Rust implementation in \`crates/snarg-pq-core/src/tenant_assertion_v1.rs\`.
- The Rust test module embeds one positive payload vector (199 bytes), one 32-byte Ed25519 public key, and one 64-byte detached signature. It checks that the Rust encoder reproduces the embedded payload hex and that the Rust verifier accepts the signature.
- The same Rust module tests selected malformed conditions, including invalid actor/lifetime and empty, oversized, or NUL-containing strings. The decoder also rejects malformed framing, invalid UTF-8, truncation, and trailing bytes.
- PR #258's PostgreSQL provider/bootstrap tests exercise the SQL-callable Ed25519 primitive and ownership/privilege boundaries. They do not implement a second Tenant Assertion encoder/decoder or establish independent protocol interpretation.
- The PostgreSQL provider delegates to the same shared Rust core implementation. A Rust test and a PostgreSQL wrapper around that same core are useful integration evidence, but they are not independent encoder/decoder implementations.

**Independence requirement:**

1. Commission a second implementation in a different codebase and preferably a different language/runtime, written from the approved normative specification—not translated line-by-line from the Rust source or generated from its implementation.
2. The independent implementation must separately encode and decode every field, enforce all field limits and semantic rules, reject non-canonical or malformed inputs, and verify detached Ed25519 signatures over the exact domain-prefixed original bytes.
3. It must not call, link, bind to, or reuse the Rust codec as its serialization oracle. Shared cryptographic libraries are acceptable only if their use is documented; serialization, parsing, validation, and byte construction must be independently implemented.
4. Both implementations must consume the same versioned, language-neutral corpus. Each implementation must run as a producer and consumer: encode canonical structured cases and compare exact bytes; decode bytes produced by the other implementation; and independently classify every positive and negative vector.
5. Any disagreement is a release-blocking failure. Do not resolve disagreements by changing expected outputs to match one implementation. First determine whether the normative specification is ambiguous, then correct the specification and regenerate the corpus under review.

**Required corpus structure:**

- A machine-readable manifest with protocol version, case ID, category, expected accept/reject result, expected error class where normative, and checksum of each byte artifact.
- Separate exact payload, detached signature, and public-key octet artifacts. Hex may be used as a human-readable representation, but the manifest must state the decoded octets and lengths unambiguously.
- Positive vectors covering every actor type, every field, minimum and maximum lengths, multi-byte UTF-8 where permitted, integer boundaries, lifetime boundaries, nonce and 16-byte reference handling, and valid Ed25519 signatures.
- Negative vectors covering every truncated field boundary, wrong magic/version/algorithm, zero or oversized lengths, invalid UTF-8, embedded NUL, invalid actor, invalid or excessive lifetime, integer overflow/range failures, trailing bytes, malformed key/signature lengths, altered payload/signature, wrong domain prefix, and all semantic comparison rules approved under Conditions 2 and 7.
- Differential vectors for the exact issuer/audience/key-ID matching behavior, authorization-epoch range, transaction-ID mapping, and decision-reference semantics once Conditions 2–7 are normatively resolved.
- Deterministic generation instructions, corpus version, immutable source commit, SHA-256 checksums, and a reviewable record of who generated and independently verified the corpus.

**Required cross-implementation checks:**

- Rust reference encoder output equals independent encoder output byte-for-byte for every positive structured case.
- Rust decoder and independent decoder accept and decode each other's positive payloads to identical typed field values.
- Both decoders reject every negative payload; where error classes are normative, both report the specified class. Implementation-specific internal error messages need not match.
- Both verifiers accept every valid payload/key/signature tuple and reject tampered payloads, wrong signatures, wrong public keys, wrong domain separation, and invalid lengths.
- Re-encoding a successfully decoded canonical payload reproduces the exact original bytes. No decoder may silently normalize or rewrite signed bytes.
- Run the full corpus in CI for both implementations and preserve machine-readable results and corpus checksums as review artifacts. Include fuzz/property tests as additional coverage, not as a replacement for fixed vectors.

**Current evidence and gap:**

- The current Rust positive vector is an internal reference fixture, not an independently generated protocol oracle.
- The PostgreSQL extension calls the shared Rust core; it does not satisfy the independent encoder/decoder requirement.
- No inspected PR or repository artifact supplies a separately implemented encoder/decoder, an independently generated complete positive/negative corpus, or a differential CI report.
- Conditions 1–7 are still open or provisional. Therefore a complete authoritative corpus cannot be frozen until the normative framing, text semantics, signature transport, xid8 mapping, epoch semantics, decision-reference lifecycle, and trust-registry rules are resolved.

**Current status:** no independent implementation or complete cross-implementation conformance corpus was found in the inspected PR #255 candidate, PR #258 provider tests, or PR #269 decision record. Condition 8 remains OPEN and blocks normative v1 approval. This analysis does not authorize a second implementation, production parser/signer changes, schema changes, migration, grants, deployment, release, or merge.


### Condition 9 — disposition of the CBOR/COSE alternative (proposed; not yet approved)

**Proposal located:** PR #206, titled "docs(security): close tenant authority schema decisions", contains decision-matrix item 8 proposing deterministic CBOR (RFC 8949) as the assertion encoding candidate and COSE_Sign1 as the signature-envelope candidate. The proposal makes this subject to independent cryptographic review and cross-language vectors; it does not establish an implemented or approved protocol. PR #206 is open, draft, and unmerged.

**Competing v1 candidates:**

- PR #255 supplies a fixed-order binary payload with explicit field lengths and a detached 64-byte Ed25519 signature over the exact domain-prefixed payload bytes. It is the provisional Option A direction recorded in this decision document, not final normative approval.
- PR #206 proposes deterministic CBOR plus a COSE_Sign1 envelope. COSE_Sign1 has its own protected-header, payload, and signature structure and cannot be treated as an interchangeable transport wrapper around the PR #255 detached-signature contract without a separately specified profile.
- The inspected PR #206 decision proposal does not itself provide a complete assertion-specific CBOR schema/profile, complete positive and negative byte corpus, an independent encoder/decoder, or cross-implementation conformance evidence.
- The inspected PR #255 Rust implementation and its positive fixture do not prove the CBOR/COSE candidate or settle the architectural comparison.

**Accepted owner disposition (2026-12-26):**

The project owner accepted the recommendation to keep PR #255 as the sole provisional Tenant Assertion v1 candidate and reserve deterministic CBOR plus a fully specified COSE_Sign1 profile for a possible separately versioned future protocol. This does not approve a future v2, reject or supersede PR #206 as a whole, or close Conditions 1–8. No dual v1 interpretation is permitted.

**Disposition details:**

1. Do not adopt CBOR/COSE as a second interpretation of Tenant Assertion v1. V1 must have exactly one normative payload framing and one normative signature construction.
2. Retain PR #255's fixed-order binary candidate as the sole provisional v1 direction, consistent with the previously recorded Option A decision. This remains conditional on closure of Conditions 1–8 and independent security review.
3. Explicitly reserve deterministic CBOR plus a precisely profiled COSE_Sign1 construction for a possible future, separately versioned protocol (candidate v2). Reservation is not approval, implementation authorization, or a commitment to ship v2.
4. A future CBOR/COSE version must define its own assertion schema, deterministic encoding profile, permitted CBOR types and tags, duplicate/unknown-field handling, integer and text constraints, protected-header parameters, algorithm identification, payload-detachment rules, external AAD/domain separation, key selection and trust semantics, and canonical positive/negative vectors.
5. Any future alternative must have independent implementations and cross-language conformance evidence equivalent to Condition 8, plus a migration and downgrade-prevention plan. A verifier must reject an assertion whose version/format is unsupported; it must never guess the format from payload bytes or retry verification under another format.
6. Record the accepted non-v1 disposition in PR #206's decision record: its CBOR/COSE row is a proposal reserved only for a possible separately versioned future protocol; it is not the Tenant Assertion v1 format. This does not reject or supersede the remaining tenant-authority decisions in PR #206.
7. Do not alter PR #255's wire format, production parser/signer, schema, migrations, grants, or runtime behavior as part of this documentation analysis.

**Required decision evidence:**

- A protocol-owner record explicitly states the v1 choice and the non-v1 status of the CBOR/COSE proposal.
- The record explains that COSE_Sign1 and detached Ed25519 signatures are distinct constructions and cannot share a v1 interpretation.
- PR #206's final disposition is reflected consistently in the authoritative decision record and any superseding architecture decision.
- If CBOR/COSE is ever reconsidered, the review includes an explicit version boundary, complete profile, independent implementations, conformance corpus, downgrade tests, and interoperability plan.

**Current status:** The project owner accepted the Condition 9 disposition on 2026-12-26. PR #255 remains the sole provisional v1 candidate; PR #206's CBOR/COSE candidate is reserved for possible separately versioned future consideration and is not a v1 alternative. Condition 9 owner disposition is RECORDED; implementation/specification consistency updates and independent review remain outstanding. Conditions 1–8 remain OPEN. Tenant Assertion v1 is not normatively approved.
