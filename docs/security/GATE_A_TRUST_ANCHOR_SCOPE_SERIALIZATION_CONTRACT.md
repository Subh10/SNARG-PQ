# Gate A Trust-Anchor Scope Serialization Contract

Status: **proposed design decision for review**. This document addresses same-scope registration, resolution, and lifecycle serialization. It is design-only: no executable DDL, SQL functions, runtime grants, migration, deployment, merge, or release.

Parent decisions:
- `docs/security/GATE_A_TRUST_ANCHOR_REGISTRY_SCHEMA_CONTRACT.md`
- `docs/security/GATE_A_TRUST_ANCHOR_RESOLVER_LOCKING_SEMANTICS.md`
- `docs/security/GATE_A_TRUST_ANCHOR_VERSION_ALLOCATION_CONTRACT.md`

## 1. Decision proposed: a durable scope row as the serialization point

Add a protected relation, provisionally named `snarg_control.trust_anchor_scopes`, containing exactly one permanent row for each exact issuer/key-ID/audience tuple:

- internal `scope_id` primary key;
- `issuer`, `key_id`, and `audience` using UTF-8 text with C collation and the already-approved byte/grammar constraints;
- a unique constraint over the exact three-column tuple.

The scope tuple is immutable. Scope rows are not deleted when revisions are revoked or retired; historical identity and serialization point remain stable.

All operations that can change or rely on eligibility for one scope acquire a lock on this scope row **before** locking or mutating revision rows:

- registration acquires `FOR UPDATE`;
- revocation/retirement acquires `FOR UPDATE`;
- trusted resolution acquires `FOR SHARE`.

The lock is held until the caller's top-level transaction ends. This scope-row lock is the serialization point that prevents registration phantoms while a resolver evaluates all revisions for the tuple.

This is a candidate additive schema, not approved executable DDL.

## 2. Registration protocol

Within the caller's explicit top-level transaction and pinned backend:

1. Validate the signed-protocol scope values without normalization, trimming, case folding, or re-encoding.
2. Insert the scope tuple with `INSERT ... ON CONFLICT DO NOTHING`.
3. Select that exact scope row using C-collated equality and acquire `FOR UPDATE`.
4. After the lock is acquired, inspect all active revisions for the scope using a fresh READ COMMITTED command/snapshot.
5. Reject any proposed validity interval that overlaps an existing active revision's half-open interval. Use the same interval convention as resolution: `[valid_from, valid_until)`; adjacent intervals where one ends exactly as the next begins do not overlap.
6. Allocate the immutable revision number from the database-owned global sequence described by the parent version-allocation contract.
7. Insert the immutable revision and its required audit event/outbox effect atomically.
8. Retain the scope lock through transaction completion.

The uniqueness constraint on `(issuer, key_id, audience, record_version)` remains mandatory. The global sequence ensures distinct version allocation; the scope lock and overlap check enforce the one-eligible-revision invariant.

If two transactions race to create a previously unseen scope, the unique tuple constraint arbitrates the insert. The losing transaction's `ON CONFLICT DO NOTHING` then selects and locks the committed scope row. If the creating transaction rolls back, a waiter may create the row itself. No caller-selected scope ID is accepted.

## 3. Resolver protocol

The trusted resolver must acquire the scope lock before enumerating revisions:

1. Decode the exact assertion bytes and obtain issuer, key ID, and audience from the decoded signed claims.
2. Select the exact existing scope row using C-collated equality and acquire `FOR SHARE`. Do not create a scope row during resolution.
3. If no scope row exists, fail closed as unregistered.
4. In a subsequent READ COMMITTED command, select every revision for that scope ordered by ascending `record_version` and acquire `FOR SHARE` on those rows.
5. Capture one database verification instant after all locks have been acquired.
6. Evaluate lifecycle and half-open validity against the locked row values. Require exactly one eligible revision.
7. Verify the signature with only the public key and algorithm from that locked revision.
8. Retain both scope and revision locks through challenge consumption, backend/transaction binding, authority evaluation, audit/outbox, protected work, and final top-level commit or rollback.

A registration or lifecycle transaction needs `FOR UPDATE` on the same scope row and therefore cannot add, revoke, or retire a revision while a resolver is relying on the scope's complete revision set. This closes the missing-row/phantom race that revision-row locks alone cannot close.

A resolver encountering a concurrently uncommitted first-time scope insertion may fail closed because the row is not yet visible. Retrying after registration commits is permitted; accepting caller-supplied key material is not.

## 4. Lifecycle protocol

Revocation and retirement:

1. Acquire `FOR UPDATE` on the exact scope row.
2. Lock the target immutable revision row.
3. Validate the one-way lifecycle transition and authenticated actor/reason contract.
4. Update only permitted lifecycle metadata and write audit/outbox effects atomically.
5. Retain locks through top-level transaction completion.

A lifecycle operation cannot bypass the scope lock and directly update a revision. Direct runtime table access remains denied. The controlled interface must reject a target revision whose stored scope does not exactly match the requested scope.

## 5. Global lock order

The trust-anchor prefix becomes:

1. Exact scope row, ordered by the exact C-collated tuple `(issuer, key_id, audience)`.
2. Revision rows within each scope, ordered by ascending `record_version`.
3. Challenge rows ordered by challenge ID.
4. Verified-binding rows ordered by binding ID.
5. Canonical authority rows in the already documented deterministic order.
6. Audit/outbox effects under a separately proven lock graph.

Transactions operating on multiple trust-anchor scopes must acquire all scope locks in ascending bytewise tuple order before acquiring any revision lock. They must then acquire revision locks in the corresponding scope/version order. No path may acquire a revision lock first and then request its scope lock.

The controlled interface must document whether any operation legitimately spans multiple scopes. If not, it should reject multi-scope requests rather than introduce an unreviewed lock set.

## 6. Why this approach

A durable scope row provides an explicit database serialization object and avoids relying on:
- `MAX(record_version) + 1`;
- advisory-lock key derivation and hash-collision policy;
- an exclusion constraint that introduces GiST/operator-class and extension dependencies;
- revision-row locks alone, which cannot lock a scope with zero revisions or prevent a concurrent new revision from appearing.

The cost is one permanent row per exact scope and one additional lock acquired by every trusted resolution and lifecycle/registration operation. Scope rows must be protected, immutable, non-deletable, and included in backup/restore and catalog acceptance checks.

## 7. Failure and retry semantics

- A failed registration rolls back its scope row (if newly created), revision, audit event, and outbox effect; a consumed sequence value may remain as a gap.
- A resolver with no committed scope row fails closed.
- A resolver holding `FOR SHARE` blocks registration/revocation/retirement for that scope until its transaction ends.
- Registration/lifecycle holding `FOR UPDATE` blocks resolution for that scope until commit/rollback; a waiting resolver must evaluate state in a fresh READ COMMITTED command after acquiring the lock.
- Deadlock, cancellation, timeout, serialization, or lock failure aborts the operation; no partial protected work or lifecycle evidence may remain.
- No automatic retry may reuse caller-supplied key material or a stale pre-lock eligibility result.

## 8. PostgreSQL 16/17 acceptance tests

Through actual controlled interfaces under a non-owner runtime role, test:

1. Two first-time registrations race to create the same scope; exactly one durable scope row exists and both version allocations remain unique if both valid registrations eventually succeed.
2. First-time registration rolls back while another registration waits; waiter can create the scope and complete without orphaned state.
3. Resolver holding `FOR SHARE` blocks same-scope registration until commit.
4. Resolver holding `FOR SHARE` blocks same-scope revocation/retirement until commit.
5. Registration holding `FOR UPDATE` blocks a resolver; after registration commits, resolver sees the complete committed revision set.
6. Revocation holding `FOR UPDATE` blocks a resolver; after revocation commits, resolver rejects the terminal revision.
7. Two concurrent registrations with overlapping active validity intervals cannot both commit.
8. Adjacent half-open intervals are accepted; overlapping intervals are rejected.
9. Distinct key IDs can overlap under the approved rotation policy; same-scope ambiguity is never resolved by highest version.
10. A resolver cannot observe a phantom eligible revision between scope lock and revision enumeration.
11. Multi-scope operations acquire scope locks in exact bytewise order and do not deadlock under adversarial schedules.
12. Cancellation, timeout, rollback, pool reuse, audit failure, and outbox failure leave no partial scope/revision/audit/outbox state.
13. Runtime roles cannot read/write scope or revision tables, delete scope rows, bypass controlled interfaces, or call the raw sequence.
14. Catalog checks prove scope uniqueness, C collations, constraints, ownership, privileges, and absence of triggers/FKs/cascades/deferred edges into canonical authority tables.

Capture backend PID, top-level XID, scope tuple, lock mode, blocker graph, SQLSTATE, verification instant, revision versions, and committed scope/revision/audit/outbox state.

Fixture-only owner-level tests do not satisfy acceptance.

## 9. Remaining blockers

This proposal does not finalize:
- exact DDL, relation names, constraints, sequence ownership, and grants;
- SQL API signatures, transaction ownership, and error taxonomy;
- exact audit event/target/reason vocabulary and bootstrap ceremony;
- proof of scope lock order against all authority, challenge, binding, audit, and outbox paths;
- additive migration, recovery, backup/restore, and independent security review.

Gate A remains OPEN. The scope row is a proposed serialization design, not an implemented production trust-anchor registry.
