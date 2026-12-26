# Tenant Assertion v1 — Condition 2: Text and Identifier Canonicality Proposal

**Status:** Owner decision proposal for review; NOT approved and NOT closed.  
**Baseline:** PR #255 fixed-order binary candidate; PR #269 records the protocol-owner decision baseline.  
**Scope:** Text-field semantics only. This document does not change the wire layout or authorize production implementation, migrations, grants, deployment, release, or merge.

## 1. Decision requested

Resolve one question for every text field: which exact byte sequence is signed, accepted, stored, and compared?

The current Rust candidate:
- accepts non-empty valid UTF-8 within the field's byte limit;
- rejects embedded NUL;
- preserves the supplied UTF-8 bytes;
- does not normalize Unicode, case-fold, parse URIs, or enforce field-specific identifier grammars.

The proposal below makes that behavior explicit and adds field-specific comparison rules. It is a review proposal, not a claim that the protocol owner has accepted these rules.

## 2. Normative principles proposed

If accepted, the v1 specification should use these principles:

1. **Original bytes are authoritative.** The exact payload octets received are the bytes covered by the signature. A verifier MUST verify those original octets and MUST NOT normalize, trim, case-fold, decode-and-re-encode, or otherwise rewrite a text field before signature verification.
2. **UTF-8 validity is mandatory.** Each length-prefixed text field is a non-empty, well-formed UTF-8 byte sequence within its existing field-specific octet limit.
3. **No Unicode normalization.** NFC, NFD, NFKC, and NFKD transformations are not performed. Canonically equivalent Unicode strings with different UTF-8 encodings remain different identifiers.
4. **No case folding.** Comparisons are case-sensitive unless a future separately versioned protocol explicitly says otherwise.
5. **No implicit whitespace handling.** Leading/trailing whitespace is not trimmed; whitespace is not silently collapsed.
6. **No implicit URI canonicalization.** URI-looking values are not parsed and rewritten for comparison. No scheme/host lowercasing, percent-decoding, default-port removal, path normalization, trailing-slash removal, or IDNA conversion is performed by the assertion verifier.
7. **Octet limits remain octet limits.** The existing maxima are UTF-8 octets, not Unicode scalar values, grapheme clusters, or display characters.
8. **No replacement decoding.** Invalid UTF-8 MUST be rejected; U+FFFD replacement or lossy decoding is forbidden.

## 3. Proposed field-specific profile

| Field | Proposed semantic type | Proposed validation and comparison |
|---|---|---|
| tenant_id | Opaque tenant identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison. Broker and database MUST use the same canonical stored identifier bytes and MUST NOT apply collation-based equivalence. |
| subject_id | Opaque subject identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison. Issuer context remains part of the identity namespace; subject_id alone is not globally unique. |
| issuer | Opaque issuer identifier (URI syntax may be used by deployment convention) | Valid UTF-8; non-empty; no NUL; exact byte comparison against the registered issuer value. No URI parsing or canonicalization by the verifier. |
| audience | Opaque audience identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison against the registered audience value. No URI parsing or canonicalization by the verifier. |
| key_id | ASCII trust-key selector | Proposed grammar: `[A-Za-z0-9][A-Za-z0-9._:-]{0,63}`. ASCII-only; case-sensitive; exact byte comparison. |
| operation_scope | ASCII operation identifier | Proposed candidate grammar, aligned with the existing authority migration: `^[a-z][a-z0-9_]*([.][a-z][a-z0-9_]*)+# Tenant Assertion v1 — Condition 2: Text and Identifier Canonicality Proposal

**Status:** Owner decision proposal for review; NOT approved and NOT closed.  
**Baseline:** PR #255 fixed-order binary candidate; PR #269 records the protocol-owner decision baseline.  
**Scope:** Text-field semantics only. This document does not change the wire layout or authorize production implementation, migrations, grants, deployment, release, or merge.

## 1. Decision requested

Resolve one question for every text field: which exact byte sequence is signed, accepted, stored, and compared?

The current Rust candidate:
- accepts non-empty valid UTF-8 within the field's byte limit;
- rejects embedded NUL;
- preserves the supplied UTF-8 bytes;
- does not normalize Unicode, case-fold, parse URIs, or enforce field-specific identifier grammars.

The proposal below makes that behavior explicit and adds field-specific comparison rules. It is a review proposal, not a claim that the protocol owner has accepted these rules.

## 2. Normative principles proposed

If accepted, the v1 specification should use these principles:

1. **Original bytes are authoritative.** The exact payload octets received are the bytes covered by the signature. A verifier MUST verify those original octets and MUST NOT normalize, trim, case-fold, decode-and-re-encode, or otherwise rewrite a text field before signature verification.
2. **UTF-8 validity is mandatory.** Each length-prefixed text field is a non-empty, well-formed UTF-8 byte sequence within its existing field-specific octet limit.
3. **No Unicode normalization.** NFC, NFD, NFKC, and NFKD transformations are not performed. Canonically equivalent Unicode strings with different UTF-8 encodings remain different identifiers.
4. **No case folding.** Comparisons are case-sensitive unless a future separately versioned protocol explicitly says otherwise.
5. **No implicit whitespace handling.** Leading/trailing whitespace is not trimmed; whitespace is not silently collapsed.
6. **No implicit URI canonicalization.** URI-looking values are not parsed and rewritten for comparison. No scheme/host lowercasing, percent-decoding, default-port removal, path normalization, trailing-slash removal, or IDNA conversion is performed by the assertion verifier.
7. **Octet limits remain octet limits.** The existing maxima are UTF-8 octets, not Unicode scalar values, grapheme clusters, or display characters.
8. **No replacement decoding.** Invalid UTF-8 MUST be rejected; U+FFFD replacement or lossy decoding is forbidden.

## 3. Proposed field-specific profile

| Field | Proposed semantic type | Proposed validation and comparison |
|---|---|---|
| tenant_id | Opaque tenant identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison. Broker and database MUST use the same canonical stored identifier bytes and MUST NOT apply collation-based equivalence. |
| subject_id | Opaque subject identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison. Issuer context remains part of the identity namespace; subject_id alone is not globally unique. |
| issuer | Opaque issuer identifier (URI syntax may be used by deployment convention) | Valid UTF-8; non-empty; no NUL; exact byte comparison against the registered issuer value. No URI parsing or canonicalization by the verifier. |
| audience | Opaque audience identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison against the registered audience value. No URI parsing or canonicalization by the verifier. |
| key_id | ASCII trust-key selector | Proposed grammar: `[A-Za-z0-9][A-Za-z0-9._:-]{0,63}`. ASCII-only; case-sensitive; exact byte comparison. |
| operation_scope | ASCII operation identifier | . ASCII lowercase dot-separated segments; underscore is permitted within a segment; at least two segments are required; exact byte comparison. Owner approval and a complete value inventory are still required. |

The existing byte maxima remain unchanged: tenant_id 128, subject_id 256, issuer 128, audience 128, key_id 64, operation_scope 128.

### 3.1 Identifier storage and database comparison

For tenant_id and subject_id, the broker's identity mapping and the database's authority lookup MUST be byte-consistent. The implementation must not rely on locale-sensitive collations, case-insensitive collations, Unicode-normalizing collations, or application-layer transformations that can make two distinct signed byte strings resolve to one database identity.

Before approval, the schema owner must identify the actual PostgreSQL column types, collations, constraints, and lookup expressions used for these values. If the current schema cannot guarantee byte-exact identity resolution, that is an implementation blocker to record separately; this proposal does not authorize a schema change.

### 3.2 Issuer and audience URI-looking values

The verifier treats issuer and audience as opaque registered identifiers. URI syntax does not grant equivalence rules. For example, the following remain distinct unless the trust registry explicitly stores the exact same byte sequence:
- `https://EXAMPLE.test/issuer` vs `https://example.test/issuer`
- `https://example.test/a%2Fb` vs `https://example.test/a/b`
- `https://example.test/issuer` vs `https://example.test/issuer/`
- a Unicode hostname vs its IDNA A-label form.

A deployment that wants URI canonicalization must perform it once at trusted registration/issuance boundaries, store the resulting canonical identifier, and then place and compare that exact value. The assertion verifier itself must not independently canonicalize either side. The owner must decide whether this registration-time approach is acceptable for v1 or whether issuer/audience should instead be restricted to a narrower ASCII profile.

### 3.3 Key ID and operation scope

The proposed key_id grammar prevents Unicode confusables and invisible Unicode characters from entering trust-key selection. Key IDs remain case-sensitive; `Key-A` and `key-a` are different selectors.

The proposed operation_scope grammar is now aligned with the existing experimental authority migration's CHECK constraint: `^[a-z][a-z0-9_]*([.][a-z][a-z0-9_]*)+# Tenant Assertion v1 — Condition 2: Text and Identifier Canonicality Proposal

**Status:** Owner decision proposal for review; NOT approved and NOT closed.  
**Baseline:** PR #255 fixed-order binary candidate; PR #269 records the protocol-owner decision baseline.  
**Scope:** Text-field semantics only. This document does not change the wire layout or authorize production implementation, migrations, grants, deployment, release, or merge.

## 1. Decision requested

Resolve one question for every text field: which exact byte sequence is signed, accepted, stored, and compared?

The current Rust candidate:
- accepts non-empty valid UTF-8 within the field's byte limit;
- rejects embedded NUL;
- preserves the supplied UTF-8 bytes;
- does not normalize Unicode, case-fold, parse URIs, or enforce field-specific identifier grammars.

The proposal below makes that behavior explicit and adds field-specific comparison rules. It is a review proposal, not a claim that the protocol owner has accepted these rules.

## 2. Normative principles proposed

If accepted, the v1 specification should use these principles:

1. **Original bytes are authoritative.** The exact payload octets received are the bytes covered by the signature. A verifier MUST verify those original octets and MUST NOT normalize, trim, case-fold, decode-and-re-encode, or otherwise rewrite a text field before signature verification.
2. **UTF-8 validity is mandatory.** Each length-prefixed text field is a non-empty, well-formed UTF-8 byte sequence within its existing field-specific octet limit.
3. **No Unicode normalization.** NFC, NFD, NFKC, and NFKD transformations are not performed. Canonically equivalent Unicode strings with different UTF-8 encodings remain different identifiers.
4. **No case folding.** Comparisons are case-sensitive unless a future separately versioned protocol explicitly says otherwise.
5. **No implicit whitespace handling.** Leading/trailing whitespace is not trimmed; whitespace is not silently collapsed.
6. **No implicit URI canonicalization.** URI-looking values are not parsed and rewritten for comparison. No scheme/host lowercasing, percent-decoding, default-port removal, path normalization, trailing-slash removal, or IDNA conversion is performed by the assertion verifier.
7. **Octet limits remain octet limits.** The existing maxima are UTF-8 octets, not Unicode scalar values, grapheme clusters, or display characters.
8. **No replacement decoding.** Invalid UTF-8 MUST be rejected; U+FFFD replacement or lossy decoding is forbidden.

## 3. Proposed field-specific profile

| Field | Proposed semantic type | Proposed validation and comparison |
|---|---|---|
| tenant_id | Opaque tenant identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison. Broker and database MUST use the same canonical stored identifier bytes and MUST NOT apply collation-based equivalence. |
| subject_id | Opaque subject identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison. Issuer context remains part of the identity namespace; subject_id alone is not globally unique. |
| issuer | Opaque issuer identifier (URI syntax may be used by deployment convention) | Valid UTF-8; non-empty; no NUL; exact byte comparison against the registered issuer value. No URI parsing or canonicalization by the verifier. |
| audience | Opaque audience identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison against the registered audience value. No URI parsing or canonicalization by the verifier. |
| key_id | ASCII trust-key selector | Proposed grammar: `[A-Za-z0-9][A-Za-z0-9._:-]{0,63}`. ASCII-only; case-sensitive; exact byte comparison. |
| operation_scope | ASCII operation identifier | Proposed candidate grammar, aligned with the existing authority migration: `^[a-z][a-z0-9_]*([.][a-z][a-z0-9_]*)+# Tenant Assertion v1 — Condition 2: Text and Identifier Canonicality Proposal

**Status:** Owner decision proposal for review; NOT approved and NOT closed.  
**Baseline:** PR #255 fixed-order binary candidate; PR #269 records the protocol-owner decision baseline.  
**Scope:** Text-field semantics only. This document does not change the wire layout or authorize production implementation, migrations, grants, deployment, release, or merge.

## 1. Decision requested

Resolve one question for every text field: which exact byte sequence is signed, accepted, stored, and compared?

The current Rust candidate:
- accepts non-empty valid UTF-8 within the field's byte limit;
- rejects embedded NUL;
- preserves the supplied UTF-8 bytes;
- does not normalize Unicode, case-fold, parse URIs, or enforce field-specific identifier grammars.

The proposal below makes that behavior explicit and adds field-specific comparison rules. It is a review proposal, not a claim that the protocol owner has accepted these rules.

## 2. Normative principles proposed

If accepted, the v1 specification should use these principles:

1. **Original bytes are authoritative.** The exact payload octets received are the bytes covered by the signature. A verifier MUST verify those original octets and MUST NOT normalize, trim, case-fold, decode-and-re-encode, or otherwise rewrite a text field before signature verification.
2. **UTF-8 validity is mandatory.** Each length-prefixed text field is a non-empty, well-formed UTF-8 byte sequence within its existing field-specific octet limit.
3. **No Unicode normalization.** NFC, NFD, NFKC, and NFKD transformations are not performed. Canonically equivalent Unicode strings with different UTF-8 encodings remain different identifiers.
4. **No case folding.** Comparisons are case-sensitive unless a future separately versioned protocol explicitly says otherwise.
5. **No implicit whitespace handling.** Leading/trailing whitespace is not trimmed; whitespace is not silently collapsed.
6. **No implicit URI canonicalization.** URI-looking values are not parsed and rewritten for comparison. No scheme/host lowercasing, percent-decoding, default-port removal, path normalization, trailing-slash removal, or IDNA conversion is performed by the assertion verifier.
7. **Octet limits remain octet limits.** The existing maxima are UTF-8 octets, not Unicode scalar values, grapheme clusters, or display characters.
8. **No replacement decoding.** Invalid UTF-8 MUST be rejected; U+FFFD replacement or lossy decoding is forbidden.

## 3. Proposed field-specific profile

| Field | Proposed semantic type | Proposed validation and comparison |
|---|---|---|
| tenant_id | Opaque tenant identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison. Broker and database MUST use the same canonical stored identifier bytes and MUST NOT apply collation-based equivalence. |
| subject_id | Opaque subject identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison. Issuer context remains part of the identity namespace; subject_id alone is not globally unique. |
| issuer | Opaque issuer identifier (URI syntax may be used by deployment convention) | Valid UTF-8; non-empty; no NUL; exact byte comparison against the registered issuer value. No URI parsing or canonicalization by the verifier. |
| audience | Opaque audience identifier | Valid UTF-8; non-empty; no NUL; exact byte comparison against the registered audience value. No URI parsing or canonicalization by the verifier. |
| key_id | ASCII trust-key selector | Proposed grammar: `[A-Za-z0-9][A-Za-z0-9._:-]{0,63}`. ASCII-only; case-sensitive; exact byte comparison. |
| operation_scope | ASCII operation identifier | . ASCII lowercase dot-separated segments; underscore is permitted within a segment; at least two segments are required; exact byte comparison. Owner approval and a complete value inventory are still required. |

The existing byte maxima remain unchanged: tenant_id 128, subject_id 256, issuer 128, audience 128, key_id 64, operation_scope 128.

### 3.1 Identifier storage and database comparison

For tenant_id and subject_id, the broker's identity mapping and the database's authority lookup MUST be byte-consistent. The implementation must not rely on locale-sensitive collations, case-insensitive collations, Unicode-normalizing collations, or application-layer transformations that can make two distinct signed byte strings resolve to one database identity.

Before approval, the schema owner must identify the actual PostgreSQL column types, collations, constraints, and lookup expressions used for these values. If the current schema cannot guarantee byte-exact identity resolution, that is an implementation blocker to record separately; this proposal does not authorize a schema change.

### 3.2 Issuer and audience URI-looking values

The verifier treats issuer and audience as opaque registered identifiers. URI syntax does not grant equivalence rules. For example, the following remain distinct unless the trust registry explicitly stores the exact same byte sequence:
- `https://EXAMPLE.test/issuer` vs `https://example.test/issuer`
- `https://example.test/a%2Fb` vs `https://example.test/a/b`
- `https://example.test/issuer` vs `https://example.test/issuer/`
- a Unicode hostname vs its IDNA A-label form.

A deployment that wants URI canonicalization must perform it once at trusted registration/issuance boundaries, store the resulting canonical identifier, and then place and compare that exact value. The assertion verifier itself must not independently canonicalize either side. The owner must decide whether this registration-time approach is acceptable for v1 or whether issuer/audience should instead be restricted to a narrower ASCII profile.

### 3.3 Key ID and operation scope

The proposed key_id grammar prevents Unicode confusables and invisible Unicode characters from entering trust-key selection. Key IDs remain case-sensitive; `Key-A` and `key-a` are different selectors.

. It is lowercase ASCII, requires at least two dot-separated segments, and permits underscores within segments. This is a compatibility candidate, not yet an approved v1 rule: the migration is experimental and does not prove every active or historical scope value. Inventory all scope values before approval; do not silently rewrite any existing value.

## 4. Unicode and byte-length behavior

The following distinctions are intentional under the proposal:

- ASCII `e` (one octet) and precomposed `é` (two UTF-8 octets) are different values.
- Precomposed `é` (U+00E9) and decomposed `e` + combining acute accent (U+0065 U+0301) are different values.
- Latin `a` and Cyrillic `а` are different values.
- Uppercase and lowercase are different values.
- A multibyte value at the exact octet limit is accepted if otherwise valid; one octet over is rejected even if it is one displayed character.

No field may be truncated to fit a byte limit. No database conversion may replace invalid input or alter bytes.

## 5. Required positive and negative vector matrix

The language-neutral corpus should record exact payload bytes, field name, expected parser result, expected field value bytes, and expected comparison result. At minimum:

| Case | Input / mutation | Expected result under proposal |
|---|---|---|
| T2-001 | ASCII identifier | Accept; preserve exact bytes |
| T2-002 | Valid two-/three-/four-octet UTF-8 | Accept within octet limit; preserve exact bytes |
| T2-003 | NFC precomposed form | Accept as its exact byte sequence |
| T2-004 | NFD decomposed form | Accept as its exact, distinct byte sequence |
| T2-005 | NFC vs NFD comparison | Not equal |
| T2-006 | Latin vs Cyrillic confusable | Both may parse in opaque fields; not equal |
| T2-007 | Uppercase vs lowercase opaque ID | Both may parse; not equal |
| T2-008 | Embedded NUL | Reject |
| T2-009 | Overlong UTF-8 encoding | Reject as invalid UTF-8 |
| T2-010 | UTF-8 encoding of surrogate | Reject |
| T2-011 | Code point above U+10FFFF | Reject |
| T2-012 | Isolated continuation byte / truncated sequence | Reject |
| T2-013 | U+FFFD replacement substitution for invalid bytes | Must not be performed; original invalid input rejects |
| T2-014 | Exact maximum octet length using multibyte characters | Accept if total UTF-8 octets equal field maximum |
| T2-015 | One octet over maximum | Reject |
| T2-016 | Leading/trailing whitespace | Preserve; no trimming |
| T2-017 | URI scheme/host case variant | Distinct issuer/audience values |
| T2-018 | Percent-encoded vs decoded path variant | Distinct issuer/audience values |
| T2-019 | URI trailing slash variant | Distinct issuer/audience values |
| T2-020 | Unicode hostname vs IDNA A-label | Distinct issuer/audience values |
| T2-021 | key_id containing non-ASCII character | Reject |
| T2-022 | key_id with invalid punctuation or leading punctuation | Reject |
| T2-023 | key_id with ASCII case variation | Distinct selectors |
| T2-024 | operation_scope uppercase segment | Reject |
| T2-025 | operation_scope whitespace, invalid punctuation, empty segment, or leading/trailing dot (underscore within a segment is permitted) | Reject |
| T2-026 | operation_scope valid lowercase dotted name | Accept |
| T2-027 | Signed payload altered only by normalization | Signature verification fails over altered bytes |
| T2-028 | Database lookup under locale/case-insensitive collation | Must not collapse distinct identifier bytes |

The corpus must include raw octets, not only rendered strings. Each vector must identify whether it tests parser acceptance, registry matching, database identity mapping, or signature preservation.

## 6. Cross-component invariants

Before Condition 2 can close, evidence must show:

- Broker and verifier use the same field-specific validation profile.
- Trust-registry issuer/audience/key_id comparisons are byte-exact and case-sensitive.
- Tenant and subject identifiers resolve to the same records from the exact signed bytes.
- No component normalizes, case-folds, trims, or reserializes text after signature creation.
- Database collation and conversion behavior cannot merge distinct signed identifiers.
- Error paths reject invalid UTF-8 and grammar violations without lossy fallback.
- Existing operation-scope and key-ID values have been inventoried against the proposed grammars.

## 7. Questions requiring explicit owner disposition

1. Accept opaque exact-byte UTF-8 semantics for tenant_id and subject_id?
2. Accept issuer and audience as opaque exact-byte registry identifiers, with no verifier-side URI canonicalization?
3. Accept the proposed ASCII key_id grammar?
4. Accept the migration-aligned lowercase dotted operation_scope grammar (including underscores within segments and requiring at least two segments), after inventorying existing values?
5. Are registration-time URI canonicalization rules required, or should issuer/audience be restricted to ASCII URI identifiers?
6. Do the canonical PostgreSQL schema and actual lookup expressions guarantee byte-exact tenant/subject identity mapping?

A “yes” to the principles is not enough to close Condition 2 until the field-specific decisions, corpus, cross-component evidence, and independent conformance work are accepted.

## 8. Non-goals and release boundary

This proposal does not:
- change the wire format or field lengths;
- modify the Rust codec or any production service;
- add trust-registry or identity schema;
- define signature transport (Condition 3);
- define transaction xid8 mapping (Condition 4);
- settle authorization epoch, decision reference, or registry lifecycle semantics (Conditions 5–7);
- satisfy independent implementation requirements (Condition 8).

**Condition 2 status: OPEN — PROPOSAL FOR OWNER REVIEW.** Tenant Assertion v1 remains unapproved. No production implementation, schema change, migration, grants, deployment, release, or merge is authorized.
