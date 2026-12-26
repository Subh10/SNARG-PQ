# Gate A Trust-Anchor Resolver Locking Semantics

Status: **proposed implementation decision record for review**. This document narrows one open item in the trust-anchor registry contract. It is design-only: no executable DDL, SQL function, runtime grant, migration, deployment, merge, or release is authorized.

Parent: `docs/security/GATE_A_TRUST_ANCHOR_REGISTRY_SCHEMA_CONTRACT.md`.

## 1. Decision proposed

Use a transaction-scoped row-lock protocol for trusted resolution and lifecycle transitions:

- The trusted resolver runs only inside the caller's explicit top-level PostgreSQL transaction on one pinned backend.
- It selects rows by the exact C-collated `(issuer, key_id, audience)` tuple and locks the matching revision rows in ascending `record_version` order using `FOR SHARE`.
- The resolver does not use `FOR KEY SHARE`: the lock must conflict with lifecycle updates that do not modify a key column.
- The resolver holds those locks until the enclosing transaction ends. It must not commit, roll back, or switch connections internally.
- Revocation/retirement updates the same revision row and therefore serializes against the resolver's lock.
- The resolver evaluates lifecycle and validity only after it has acquired the locks. It captures one database verification instant with `clock_timestamp()` and evaluates the half-open interval `[valid_from, valid_until)` against that instant.
- It fails closed for no matching revision, no eligible revision, or more than one eligible revision. It never uses `ORDER BY ... LIMIT 1`, highest-version-wins, or another tie-breaker to hide ambiguity.

The exact SQL function names, argument types, result type, and SQLSTATE mapping remain subject to the API review.

## 2. Resolver algorithm contract

Within the already-open top-level transaction:

1. Parse the original assertion bytes using the shared Tenant Assertion v1 decoder. Do not normalize, trim, case-fold, or re-encode issuer, key ID, or audience.
2. Obtain issuer, key ID, and audience only from the decoded signed assertion.
3. Query all registry revisions matching the exact tuple, with exact C-collated comparisons, ordered by `record_version ASC`, and lock them with `FOR SHARE`.
4. If no rows are returned, reject as an unregistered trust anchor.
5. After the row locks have been acquired, capture one database time instant. Determine eligibility from the locked row values: lifecycle state must be `active`, `valid_from <= verification_instant`, and `verification_instant < valid_until`.
6. Require exactly one eligible revision. Zero is ineligible; more than one is a registry-integrity/ambiguity failure.
7. Verify the signature using only the public key and algorithm from that locked database row. The caller cannot supply or override either value.
8. Return an indivisible verified result containing the locked row's internal ID and immutable record version, exact scope, algorithm, decoded claims, and SHA-256 digest of the original signed bytes.
9. Retain the trust-anchor row lock through challenge consumption, backend/transaction binding, authority evaluation, decision evidence, audit/outbox, protected work, and the final top-level commit or rollback.

The registry query must not filter rows by lifecycle or validity before locking if doing so could make the implementation rely on a pre-lock eligibility observation. Lock the tuple's revisions first, then evaluate the locked values.

## 3. Race semantics

### Resolver wins the lock

- Resolver acquires `FOR SHARE` on the matching revision.
- Revocation/retirement attempting to update that revision waits.
- The protected transaction either commits all linked evidence/work referencing that immutable revision, or rolls back all of it.
- Only after the transaction ends can the lifecycle update proceed.

### Revocation/retirement wins the lock

- Lifecycle transaction updates the revision and commits.
- Resolver waits for the row lock, then evaluates the row version returned after the wait.
- If the revision is now revoked or retired, the resolver rejects it.
- The resolver must not rely on an earlier unlocked read or stale application cache.

### Registration/rotation race

- A request that sees no matching row may fail closed while a registration transaction is concurrently creating one; retry after registration commits is permitted.
- A request must never accept two eligible revisions for one exact issuer/key-ID/audience tuple.
- Approved overlap continues to use distinct key IDs. Registration must preserve the uniqueness guard against simultaneously eligible rows for one tuple.
- Concurrent version allocation must be serialized independently and must not rely on `MAX(record_version) + 1` without a proven lock/sequence design.

## 4. Isolation and snapshot requirements

- The controlled path's supported isolation level must be stated explicitly. The proposed default is PostgreSQL `READ COMMITTED`, consistent with the broader Gate A transaction contract.
- The resolver must use a locking read, not an unlocked pre-check followed by a separate lock attempt.
- Eligibility time is evaluated after lock acquisition using one captured database instant; do not use a statement-start timestamp that may predate a long lock wait.
- The resolver and subsequent binding/authorization steps remain in the same top-level transaction and on the same backend.
- If the implementation supports another isolation level, it must separately prove that post-wait state and all subsequent authority reads are current and cannot use a stale snapshot. Otherwise reject unsupported isolation levels.

## 5. Required PostgreSQL 16/17 tests

Run against the actual controlled resolver and lifecycle interfaces under a non-owner runtime role:

1. Resolver acquires the lock; concurrent revocation blocks until resolver transaction commits.
2. Resolver acquires the lock; resolver transaction rolls back; waiting revocation then commits.
3. Revocation commits first; resolver waits and then rejects the revoked row.
4. Retirement commits first; resolver waits and then rejects the retired row.
5. Lock wait crosses `valid_from` or `valid_until`; eligibility uses the post-lock captured database instant.
6. Two eligible rows for one tuple are rejected even if one has a higher version.
7. No matching row fails closed; registration racing with that request cannot cause acceptance based on caller-supplied key material.
8. Concurrent registration/version allocation cannot create duplicate or ambiguous eligible revisions.
9. Distinct-key-ID overlap succeeds for each intended key during the explicit overlap window.
10. Lock lifetime is proven through the final protected transaction boundary, including connection-pool reuse after commit/rollback.
11. Runtime roles cannot directly read or mutate registry rows or invoke an unapproved caller-key primitive as an authorization substitute.

Capture backend PID, top-level XID, `pg_locks`, `pg_stat_activity`, blocker relationships, SQLSTATE, verification instant, selected immutable record version, and committed row state.

Fixture-only owner-level tests do not satisfy acceptance.

## 6. Remaining review items

This decision record does not resolve:

- final API signatures, return/error taxonomy, or transaction-owner contract;
- whether lifecycle changes also require a separate append-only lifecycle-event relation;
- exact audit actor/reason-code registry and bootstrap ceremony;
- version allocation implementation;
- complete lock graph including audit/outbox and all registration paths;
- role ownership, SECURITY DEFINER, fixed `search_path`, RLS, and extension privilege separation;
- additive migration, recovery, backup/restore, and independent security review.

These remain blockers before executable DDL or runtime grants. Gate A remains OPEN.
