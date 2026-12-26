# Tenant Assertion v1 — Conditions 1–8 Closure Plan

**Status:** Proposed execution plan; documentation and evidence planning only.  
**Decision baseline:** PR #255 fixed-order binary remains the sole provisional v1 direction. Condition 9's owner disposition is recorded in the protocol decision record. Conditions 1–8 remain OPEN.  
**Release posture:** Tenant Assertion v1 is not normatively approved. This plan does not authorize production parser/signer work, schema changes, migrations, grants, deployment, release, or merge.

## 1. Purpose and exit rule

Turn the eight remaining protocol conditions into a bounded, reviewable sequence of decisions and evidence. Each condition closes only when its required decision is explicit, the normative specification is updated, relevant tests/evidence are attached, and the accountable security review accepts the result.

A proposal, code spike, fixture, passing unit test, or owner preference is not by itself closure. Any unresolved ambiguity or disagreement keeps the affected condition OPEN. No downstream work may silently assume an unresolved rule.

## 2. Dependency-ordered work packages

### WP-A — Resolve protocol semantics (Conditions 1–7)

**A1. Framing and field contract — Condition 1**
- Confirm the exact magic, version, algorithm identifier, field order, field presence, lengths, integer encodings, maximum payload, and trailing-byte behavior.
- Publish a field-by-field normative table, including required/forbidden values and exact rejection rules.
- Reconcile the table against PR #255 without changing implementation as part of this planning step.

**Exit evidence:** reviewed normative framing section; complete field table; boundary and malformed-framing cases.

**A2. Text and identifier semantics — Condition 2**
- Decide exact-byte versus typed canonical grammar for every text field.
- Resolve issuer/audience comparison semantics and key-ID/operation-scope grammar; explicitly state whether normalization is forbidden.
- Define tenant and subject identifier mapping so broker and database resolve identical identities.
- State all limits in UTF-8 octets.

**Exit evidence:** field-specific comparison table and Unicode/URI test matrix with expected accept/reject and equality outcomes.

**A3. Signature and transport contract — Condition 3**
- Confirm the primitive boundary: 32 raw public-key octets, 64 raw detached Ed25519 signature octets, and exact domain-prefix plus original payload bytes.
- Decide whether an external textual transport is in scope. If yes, specify exactly one canonical encoding and strict decode rules; otherwise explicitly leave textual transport outside the protocol.
- Define broker-to-database binary parameter expectations.

**Exit evidence:** exact signed-message definition; separate payload/key/signature vectors; transport decision and negative cases.

**A4. PostgreSQL transaction identity mapping — Condition 4**
- Specify how canonical unsigned xid8 text is obtained, parsed, serialized as u64 big-endian, and compared inside PostgreSQL without signed narrowing or precision loss.
- Treat any SQL cast/conversion as unapproved until tested against the actual PG16/PG17 implementation.
- Include top-level transaction and subtransaction behavior, epoch/wrap boundary, and backend pinning.

**Exit evidence:** executable PG16 and PG17 conversion proof using the intended production conversion path; boundary, mismatch, and no-narrowing evidence.

**A5. Authorization epoch semantics — Condition 5**
- Normatively define the existing wire slot membership_version as the tenant-wide authorization epoch, not a membership-row version.
- Confirm tenant scope, source of truth, signed/storage range, overflow behavior, catalogue-version separation, and all mutation paths that advance it.
- Reconcile trigger updates and lock acquisition with the complete authority lock contract.

**Exit evidence:** approved semantic definition; mutation-path inventory; PG16/PG17 tests for tenant isolation, multi-tenant principals, stale assertions, concurrency, and range/overflow.

**A6. Decision-reference lifecycle — Condition 6**
- Define the required 16-byte wire slot as a broker-generated authorization-attempt reference, if that proposed interpretation is accepted; distinguish it from the database-generated bigint decision primary key and correlation ID.
- Specify generation, nonzero policy, issuer namespace, uniqueness, retries, replay relationship, and retention/linkage expectations.
- Do not add database columns or migration in this work package.

**Exit evidence:** lifecycle/state description and vectors covering zero, uniqueness scope, retries, tampering, replay, and database decision separation.

**A7. Trust registry profile — Condition 7**
- Define exact issuer/audience/key-ID matching and registry constraints in octets.
- Decide key-ID grammar and uniqueness/lookup scope.
- Specify active/validity/revocation/rotation semantics and the lock that prevents verification from racing revocation.
- Keep private-key custody and runtime-role restrictions explicit.

**Exit evidence:** reviewed registry contract (not DDL), matching matrix, lifecycle/race test plan, and least-privilege requirements.

### WP-B — Freeze one normative specification

After WP-A decisions are accepted:
- Publish one versioned normative Tenant Assertion v1 specification.
- Ensure every field, comparison, signature, transport, transaction, epoch, identifier, and trust rule has one unambiguous interpretation.
- Cross-check the specification against PR #255, PR #260, the authority schema decisions, and the Condition 9 disposition.
- Record unresolved issues as explicit blockers; do not hide them in implementation notes.

**Exit evidence:** immutable spec version/commit, reviewer sign-off, and a traceability matrix mapping Conditions 1–7 to normative clauses and tests.

### WP-C — Build independent conformance evidence (Condition 8)

Only after WP-B is frozen:
- Produce a language-neutral, versioned positive/negative vector corpus from the normative specification.
- Implement an independent encoder/decoder in a separate codebase, preferably another language/runtime. It must not reuse the Rust codec as its serialization oracle.
- Make both implementations producers and consumers: exact-byte encode comparison, cross-decode, semantic equality, and negative classification.
- Verify signatures over exact original bytes with the approved domain separation.
- Publish deterministic generation instructions, immutable source references, SHA-256 checksums, and machine-readable CI results.
- Treat any disagreement as a blocker requiring specification clarification, not adjustment of expected values to match one implementation.

**Exit evidence:** independent implementation commit; corpus version and checksum; full differential test report; CI artifacts for both implementations.

### WP-D — Independent security review and closure

- Review the normative specification, independent implementation, corpus, trust lifecycle, PostgreSQL transaction binding, authorization epoch, and failure behavior as one system.
- Verify that no candidate behavior is being promoted beyond the approved normative contract.
- Record each condition as CLOSED only with linked evidence and named accountable reviewer approval.
- Re-open any condition affected by a later change to bytes, semantics, trust lookup, or transaction binding.

**Exit evidence:** condition-by-condition signed review record; all eight conditions closed; no unresolved protocol-critical exceptions.

## 3. Condition tracker

| Condition | Required closure artifact | Current status |
|---|---|---|
| 1 — Normative framing | Field table, byte-level rules, framing vectors | OPEN |
| 2 — Text canonicality | Per-field grammar/comparison profile and Unicode/URI vectors | OPEN |
| 3 — Signature transport | Exact octet/API contract and transport vectors | OPEN |
| 4 — PostgreSQL xid8 | PG16/17 overflow-safe conversion proof | OPEN |
| 5 — Authorization epoch | Normative tenant-epoch semantics and mutation/concurrency proof | OPEN |
| 6 — Decision identifier | Broker-attempt reference lifecycle and vectors | OPEN |
| 7 — Trust registry | Matching, uniqueness, rotation/revocation and lock contract | OPEN |
| 8 — Independent conformance | Separate implementation, shared corpus, differential CI evidence | OPEN |
| 9 — Alternative disposition | Owner disposition recorded 2026-12-26 | RECORDED |

## 4. Stop conditions

Stop and return to protocol review if any of the following occurs:
- Two components interpret the same signed bytes differently.
- A field's semantic identity or comparison rule is unresolved.
- Transaction identity passes through a lossy signed, floating-point, or 32-bit representation.
- Trust-key revocation can race successful verification without the required transaction-held lock.
- Authorization epoch can fail to advance for an authorization-relevant mutation, wrap, or be caller-selected.
- The independent implementation disagrees with the reference implementation or corpus.
- A proposed fix requires changing the v1 bytes or semantics after the normative spec is frozen.

## 5. Explicit non-authorizations

This closure plan authorizes no production implementation or operational change. In particular, it does not authorize:
- changes to production parser, signer, verifier, broker, or runtime behavior;
- schema, migration, trigger, role, grant, or trust-registry DDL changes;
- deployment, release, merge, or changes to the default branch;
- treating PR #255's current candidate or PR #257/#258's primitive tests as final protocol proof;
- treating Condition 9's recorded owner disposition as closure of Conditions 1–8.

**Current gate:** Conditions 1–8 OPEN; Condition 9 RECORDED; Tenant Assertion v1 not normatively approved; Gate A remains OPEN.
