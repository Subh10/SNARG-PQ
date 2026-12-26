# Trusted Trust-Anchor Resolution Contract

Status: **design-only security contract for review**. This document does not implement executable DDL, SQL functions, runtime grants, migration rollout, deployment, merge, or release.

Parent: `docs/security/GATE_A_ADDITIVE_IDENTITY_EVIDENCE_MIGRATION_API_SPEC.md`.

## 1. Security finding and scope

The current PostgreSQL extension exposes:

```sql
snarg_pq_verify_tenant_assertion_v1(payload bytea, public_key bytea, signature bytea)
snarg_pq_verify_tenant_assertion_v1_claims(payload bytea, public_key bytea, signature bytea)
```

These functions verify that a signature matches the public key supplied to the function and that the assertion conforms to the shared Tenant Assertion v1 decoder. They do **not** establish that the supplied key is trusted, belongs to the claimed issuer, is authorized for the claimed audience, or is currently active.

Therefore, these functions are cryptographic primitives only. Their successful result MUST NOT be treated as trusted identity, authenticated issuer, tenant membership, or authorization evidence.

A caller-selected public key is not a trust anchor. Public-key secrecy is not the issue; trusted provenance, immutable registration, scope, version, and revocation state are.

## 2. Required trusted-verifier boundary

The production verification path MUST resolve the verification key from database-controlled trust-anchor state using the exact assertion tuple:

- issuer bytes;
- key ID bytes;
- audience bytes;
- immutable trust-anchor record/version.

The trusted path MUST:

1. Parse and validate the original assertion bytes without normalization or re-encoding.
2. Resolve the exact issuer/key-ID/audience tuple from protected trust-anchor records.
3. Reject missing, ambiguous, revoked, retired, not-yet-valid, expired, or otherwise ineligible records.
4. Acquire a row lock that conflicts with trust-anchor revocation/retirement and retain it through the enclosing top-level transaction.
5. Verify the signature using the public key read from that locked record, never from a caller-provided key parameter.
6. Return a verified result bound to the exact trust-anchor record/version and digest of the original signed bytes.
7. Continue to challenge consumption and transaction binding only within the same pinned backend and top-level transaction.

No caller-supplied trust-anchor version, public key, issuer registration status, verification result, backend PID, or transaction ID is authoritative.

## 3. Rotation and revocation semantics

Trust-anchor records are immutable revisions. Rotation creates a new record/version; it MUST NOT rewrite the key material or identity metadata referenced by historical decisions.

Verification and revocation/retirement MUST serialize on the same exact trust-anchor record (or a separately proven equivalent lock protocol):

- If verification obtains the conflicting lock first, revocation waits; the verified operation either commits with evidence referencing that version or aborts in full.
- If revocation obtains the lock first and commits, a later verifier must observe the revoked/ineligible state and fail closed.
- A transaction must not verify under one version and later record evidence as another version.
- No unlocked pre-check may be relied upon after a lock wait; state must be re-read under the transaction's correct snapshot/locking semantics.

### 3.1 Controlled overlap during rotation

The approved rotation policy allows the old and new trust-anchor revisions to remain valid simultaneously during an explicitly bounded overlap window. Each revision has its own immutable validity interval and lifecycle state; overlap does not mutate or extend the old revision implicitly.

Tenant Assertion v1 currently carries `key_id` but has no established signed `key_version` claim. Therefore:

- The old and new keys MUST use distinct key IDs during an overlap window.
- The resolver MUST resolve exactly one eligible immutable revision for the assertion's issuer, key ID, and audience at verification time.
- Two simultaneously eligible revisions MUST NOT share the same issuer/key-ID/audience tuple. Such a state is ambiguous and MUST fail closed.
- The old key may be retired or revoked after the overlap window, subject to the same transaction-lock serialization rules.
- Reuse of a key ID for a different key is not permitted while any prior revision with that tuple can still be accepted or referenced as active. Any future key-ID reuse policy requires a separately versioned protocol and migration review.

This policy preserves service continuity without adding an unsigned or caller-selected version selector. If future protocol work introduces a signed key-version claim, it must be separately specified, encoded in the signed bytes, and tested for downgrade and ambiguity resistance before same-key-ID overlapping revisions are considered.

Tests must exercise both lock-winner orders, overlapping distinct-key-ID rotation, ambiguity rejection, rollback, cancellation, expiry, and connection-pool reuse on PostgreSQL 16 and 17.

## 4. SQL exposure and least privilege

The existing functions with explicit `public_key` parameters MUST be classified as low-level verification primitives, not authorization interfaces.

Before any production use:

- Runtime application roles MUST NOT be able to invoke a caller-key primitive as a substitute for the trusted verifier or use its output to create trusted bindings.
- The trusted verifier MUST be the only approved route that creates verified identity bindings.
- Runtime roles MUST NOT have direct read/write privileges on trust-anchor, challenge, binding, authority, decision, audit, or outbox tables.
- Function ownership, EXECUTE grants, SECURITY DEFINER usage, fixed search_path, row-security behavior, and extension-owner/runtime-role separation require explicit review.
- Extension installation privilege must remain separate from ordinary application runtime privilege.

Whether the low-level primitive is ungranted, restricted to a dedicated verifier owner, or retained for isolated test/diagnostic use is an implementation decision requiring review. It MUST NOT be exposed as a trusted authorization capability.

## 5. Evidence contract

A successful trusted verification result must carry, as one indivisible result:

- exact issuer, key ID, and audience bytes from the verified assertion;
- immutable trust-anchor record identity and version resolved by the database;
- exact original signed payload digest (SHA-256);
- protocol and signature algorithm identifiers;
- verified claims decoded from those exact signed bytes.

The caller must not be able to replace any of these values between verification and binding. The resulting binding must additionally be scoped to PostgreSQL's internally derived backend PID and top-level `xid8`; signed assertion fields that happen to contain PID or transaction identifiers are protocol claims and are not proof of the current database session or transaction.

## 6. Required negative and adversarial tests

On PostgreSQL 16 and 17, using actual controlled interfaces and a non-owner least-privilege runtime role:

1. A valid signature under an unregistered caller-generated key MUST NOT create a verified binding.
2. A registered key for a different issuer MUST be rejected.
3. A registered key for a different audience MUST be rejected.
4. A revoked, retired, expired, or not-yet-valid key MUST be rejected.
5. A caller-supplied key or version that conflicts with the database record MUST be ignored or rejected; it must never override database state.
6. A caller must not be able to invoke the low-level primitive and convert its boolean/composite result into trusted identity or an authorization decision.
7. Verification/revocation races must pass in both lock-winner orders.
8. A transaction must not verify under version N and commit evidence claiming version N+1.
9. Challenge replay from another backend or top-level transaction must fail.
10. Rollback, timeout, cancellation, audit failure, and outbox failure must leave no partial binding or decision evidence.
11. Direct table access and unapproved function execution by runtime roles must fail.
12. Tests must capture backend PID, top-level XID, lock/blocker relationships, SQLSTATE, and committed row state.

Fixture-only tests using an administrative owner do not satisfy this gate.

## 7. Review boundary

This contract does not select final table names, SQL signatures, index definitions, key encoding, lifecycle reason codes, cleanup strategy, or deployment procedure. Those require reconciliation with the canonical migration, full FK/trigger/index/deferred-constraint and outbox-worker lock graph, least-privilege role model, and independent security review.

Gate A remains OPEN until the actual trusted path and adversarial acceptance matrix pass on PostgreSQL 16 and 17 under least-privilege roles and receive independent review.

No merge, production migration, runtime grants, deployment, or release is authorized by this design document.
