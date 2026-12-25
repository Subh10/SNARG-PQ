# Tenant Assertion v1 — Protocol Owner Decision Record

**Status:** Option A provisionally selected by the project owner, subject to all nine conditions in §3 and independent security review. This is a direction decision only—not normative protocol approval or production authorization.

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
