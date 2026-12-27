# Gate A Trust-Anchor Revision Version Allocation Contract

Status: **proposed design decision for review**. This document selects a candidate allocation mechanism only. It is design-only: no executable DDL, SQL functions, runtime grants, migration, deployment, merge, or release is authorized.

Parents:
- `docs/security/GATE_A_TRUST_ANCHOR_REGISTRY_SCHEMA_CONTRACT.md`
- `docs/security/GATE_A_TRUST_ANCHOR_RESOLVER_LOCKING_SEMANTICS.md`
- `docs/security/GATE_A_TRUST_ANCHOR_LIFECYCLE_ACTOR_REASON_CONTRACT.md`

## 1. Decision proposed

Allocate `record_version` from one database-owned, monotonically increasing PostgreSQL `bigint` sequence shared by all trust-anchor scopes.

The sequence is global, while the uniqueness key remains the exact scope tuple plus version:

`(issuer, key_id, audience, record_version)`

For any one exact issuer/key-ID/audience scope, every subsequently allocated revision receives a greater version than every earlier allocated revision for that scope. Values need not be contiguous. Gaps are expected and harmless.

This avoids per-scope counter rows, `MAX(record_version) + 1`, and registration serialization solely for version allocation. It does not itself serialize eligibility windows or replace the separate uniqueness/overlap guard.

## 2. Why a global sequence

PostgreSQL sequence allocation is atomic across concurrent sessions and does not depend on a transaction's snapshot. It avoids the race in which two registrations both read the same current maximum and attempt to allocate the same next value.

Sequence values are not rolled back. A failed registration, transaction rollback, retry, or crash may leave gaps. This is acceptable because versions are opaque monotonic revision identifiers, not counts, timestamps, or evidence of successful commit order.

A global sequence also avoids introducing a per-scope allocator relation and its associated row locks, foreign keys, triggers, privileges, and lock-order edges into the Gate A identity prefix.

## 3. Required invariants

1. The sequence is created in the protected `snarg_control` schema and owned by the dedicated non-login control-plane owner.
2. Only the reviewed controlled registration interface may allocate a version. Runtime roles receive no direct sequence privileges and no direct table privileges.
3. The controlled interface obtains the version from the database sequence; callers cannot provide, override, or reuse `record_version`.
4. The sequence is a positive `bigint`; exhaustion is a hard failure. No wraparound, reset, cycle, reuse, or silent fallback is permitted.
5. The table retains `UNIQUE (issuer, key_id, audience, record_version)`.
6. The allocated version and immutable revision row are inserted atomically in one transaction. A failed insert may consume a sequence value but must not leave a partial registry row, audit event, or outbox event.
7. A sequence value is not proof that a registration committed, and a higher version is not a resolver tie-breaker.
8. Resolver behavior remains unchanged: lock all matching scope revisions in ascending `record_version`, evaluate eligibility after locking, and require exactly one eligible revision. Never use highest-version-wins.
9. Approved old/new key overlap continues to use distinct key IDs because Tenant Assertion v1 does not carry a signed `key_version` claim.

## 4. Concurrency and ordering

Concurrent registrations may allocate versions in either session order. Sequence allocation provides unique increasing values, but transaction commit order can differ from allocation order. The contract therefore defines version order as allocation order, not commit chronology.

The controlled registration path must separately enforce the registry's active-validity overlap invariant for the exact scope. A sequence does not prevent two concurrent registrations from creating overlapping eligible windows. The implementation must choose and prove a scope-serialization/constraint strategy before DDL is approved.

Any such strategy must be reconciled with:
- resolver row locks held through the top-level transaction;
- lifecycle update locks on the same revision rows;
- deterministic trust-anchor lock ordering by exact scope and ascending version;
- audit/outbox atomicity and lock behavior;
- PostgreSQL READ COMMITTED post-wait visibility.

Do not add a per-scope allocator row or advisory-lock scheme implicitly as part of this decision. Its key derivation, collision behavior, lock ordering, and interaction with resolver/revocation must be a separately reviewed decision.

## 5. Rejected approaches

### `MAX(record_version) + 1`

Rejected. Concurrent transactions can observe the same maximum and race to allocate the same next value. A uniqueness constraint may make one fail, but does not provide a robust allocation contract or retry semantics.

### Per-scope counter row

Not selected. It can serialize allocation but adds mutable state, another relation and privilege boundary, row-lock ordering, initialization races, and recovery/backup requirements. It may be reconsidered only with a complete concurrency and lock-graph proof.

### Timestamp-derived versions

Rejected. Timestamps are not a reliable unique monotonic allocator under concurrency, clock adjustments, precision limits, or transaction scheduling.

### Caller-provided versions

Rejected. The caller must never choose a version or influence resolver selection.

## 6. PostgreSQL 16/17 acceptance requirements

Tests must exercise the actual controlled registration interface under a non-owner runtime role and demonstrate:

1. Many concurrent registrations across different scopes receive unique positive versions.
2. Concurrent registrations for one scope never receive duplicate versions.
3. Allocation order for a scope is strictly increasing by version, without asserting commit order.
4. Rollback, forced audit failure, forced outbox failure, and failed validation may create gaps but never leave partial registry/audit/outbox state.
5. Runtime roles cannot call the sequence directly, reset it, alter it, or insert a caller-selected version.
6. Sequence exhaustion/failure is fail-closed and cannot wrap or reuse values.
7. Resolver locks and selects by the exact scope; it does not choose the highest version to hide ambiguity.
8. Concurrent registration overlap protection is independently proven; sequence uniqueness alone is not accepted as proof.
9. Backup/restore and disaster-recovery procedures preserve a sequence state greater than every committed `record_version`, with an explicit recovery test.
10. Pool reuse, cancellation, statement timeout, and transaction rollback do not leak privileged sequence access or partial effects.

## 7. Remaining blockers

This decision does not finalize:
- executable sequence/table DDL, ownership, grants, and SECURITY DEFINER implementation;
- exact registration API signature, error taxonomy, and transaction ownership;
- scope-level active-window overlap serialization/constraint strategy;
- lifecycle event representation and exact event/target/reason literals;
- bootstrap ceremony and actor identity;
- full lock graph, additive migration, backup/restore, and independent security review.

Gate A remains OPEN. This document narrows only version allocation; it does not establish a production trust-anchor registry or complete any Gate A implementation gate.
