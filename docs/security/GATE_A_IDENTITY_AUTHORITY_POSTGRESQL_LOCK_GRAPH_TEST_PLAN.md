# Gate A Identity/Authority PostgreSQL Lock-Graph Test Plan

Status: docs-only adversarial test plan. This is not executable protocol approval and authorizes no production DDL, runtime grants, deployment, release, or merge.

Scope: reconcile the transaction-bound identity verifier with the canonical authority schema and its trigger/FK behavior on PostgreSQL 16 and 17. This plan supersedes no approved contract; it identifies concrete lock-mode questions that must be proven before Gate A closes.

## 1. Lock-mode facts the tests must preserve

PostgreSQL row-lock modes are not interchangeable:

| Operation | Typical row-lock mode | Important conflict |
|---|---|---|
| `SELECT ... FOR KEY SHARE` | KEY SHARE | Conflicts with DELETE or UPDATE that changes a key value; does not conflict with NO KEY UPDATE. |
| `SELECT ... FOR SHARE` | SHARE | Conflicts with NO KEY UPDATE and UPDATE. |
| `SELECT ... FOR NO KEY UPDATE` | NO KEY UPDATE | Conflicts with SHARE, NO KEY UPDATE, and UPDATE; compatible with KEY SHARE. |
| `SELECT ... FOR UPDATE` | UPDATE | Conflicts with all four row-lock modes. |
| UPDATE of a non-key column | Usually NO KEY UPDATE | May be stronger where a key/unique-index-relevant column is changed. |
| DELETE | UPDATE | Conflicts with all row-lock modes. |

An INSERT that checks a foreign key generally takes KEY SHARE on the referenced row. That fact alone does **not** serialize an FK-referencing INSERT against a concurrent update of a non-key lifecycle column, because KEY SHARE is compatible with NO KEY UPDATE. A trust-anchor `active/status` update may therefore proceed despite a challenge FK unless the actual update/constraint/trigger path takes a conflicting lock. Do not treat the presence of an FK as revocation protection.

The verifier's proposed `FOR SHARE` on the trust-anchor row is materially stronger: it conflicts with a revocation UPDATE that takes NO KEY UPDATE or UPDATE and, when held to top-level transaction end, establishes a possible serialization point. The actual SQL statement, changed columns, indexes, triggers, and lock retention must be tested.

Relation-level table locks are a separate layer. The challenge INSERT's ROW EXCLUSIVE relation lock and a later trust-anchor SELECT's ROW SHARE relation lock are compatible; they do not establish a table-lock inversion by themselves.

## 2. Concrete object inventory and current gaps

### Experimental identity PoC (not production)

- `trusted_keys`: primary key `key_id`; issuer, public key, and active flag.
- `challenges`: nonce primary key, backend PID, transaction ID, consumed flag and creation time.
- `bindings`: backend PID + transaction ID primary key.
- No FK or triggers connect trusted_keys and challenges in this PoC.
- `issue_challenge()` inserts a challenge.
- `verify_assertion()` performs an ordinary unlocked trusted-key SELECT, verifies the signature, updates the challenge to consumed, and inserts a binding.

Consequences: the PoC does not serialize key revocation against verification; it is not proof of production lock ordering. Challenge consumption is a separate row update and needs race tests.

### Canonical authority baseline

- Membership rows reference tenants and principals by FK.
- Membership-role rows reference memberships, roles, and optional grantor principals.
- Authorization decisions reference tenants, principals, and optional tenant/membership pairs.
- Audit rows reference tenants.
- Audit outbox rows reference audit event IDs.
- AFTER triggers update tenant authority-state rows after tenant, principal, membership, and membership-role mutations.
- Principal epoch fan-out discovers memberships and updates affected tenant state rows inside the trigger.
- Catalogue AFTER triggers update the singleton catalogue-state row after role, permission, and role-permission mutations.

Consequences: the current triggers can acquire state-row locks after source-row writes unless controlled callers pre-lock the complete state-row set. FK checks add implicit referenced-row locks and must be represented in the lock graph. The migration has no controlled runtime functions enforcing the proposed order.

## 3. Required transaction-level serialization contracts

### A. Verification versus emergency key revocation

Required semantics: exactly one outcome is linearized first.

- Verifier-first: verifier locks the exact immutable trust-anchor version `FOR SHARE`, checks active/not-before/not-after/revoked state after acquiring the lock, verifies the signature, consumes the matching challenge, establishes the transaction-bound binding, and retains the trust-anchor lock through protected work and top-level commit/rollback. Revocation must wait. The protected operation is ordered before revocation.
- Revocation-first: revoker locks the same trust-anchor row `FOR UPDATE` (or a proven equivalent conflicting lock), changes lifecycle state and writes audit evidence atomically, then commits. The verifier waits, obtains a fresh READ COMMITTED command snapshot after the wait, sees revoked state, and fails closed.
- A verifier that merely reads status without a retained conflicting row lock is not acceptable.
- A KEY SHARE lock obtained only as an FK side effect is not sufficient to block a non-key status update.

Test both orderings with independent sessions and explicit barriers. Assert the lock wait target/mode, state observed after wait, protected-operation outcome, audit record, and absence of a successful binding on denial.

### B. Challenge single-use versus concurrent verification

Two sessions attempt to consume the same challenge.

- Only one conditional UPDATE may transition unconsumed to consumed.
- The loser must observe zero updated rows after waiting and fail closed.
- The challenge must be bound to the current backend PID and top-level transaction ID; replay from a second backend or transaction must fail.
- The transaction that consumed the challenge must retain all effects atomically: if later protected work rolls back, challenge consumption and binding must roll back too, unless a separately approved anti-replay design explicitly specifies otherwise.

Test duplicate assertion submission, same nonce with altered assertion, expired challenge, mismatched PID/xid, and rollback after successful verification.

### C. Challenge cleanup versus verification

Define cleanup eligibility from server time and a bounded transaction policy. Cleanup must not invalidate a challenge while a legitimate verifier transaction is still within the accepted lifetime and holding the row lock.

- Verification-first: verifier locks challenge row and consumes it; cleanup must wait or skip the locked row, then see committed consumed/expired state.
- Cleanup-first: cleanup locks and deletes/marks an expired challenge; verifier must wait and then fail because the row no longer qualifies.
- Cleanup must use bounded batches (e.g. `FOR UPDATE SKIP LOCKED`) and must not lock trust anchors after challenge rows if the global identity order is trust-anchor then challenge.
- If cleanup needs trust-anchor data, resolve that requirement before acquiring challenge locks, or use an independently proven protocol that cannot create a cycle.

Test expired and non-expired rows, long-running transactions, batch overlap, cancellation, and concurrent verifier/cleanup sessions.

### D. Rotation and retirement

Test additive key activation, overlap, retirement, and terminal revocation:

- Concurrent verification against old and new keys during the configured overlap.
- Retirement racing verification: whichever obtains the trust-anchor serialization lock first determines whether that assertion may finish.
- New key activation must not change the identity or bytes of an existing key record.
- Unique constraints and FK references must not silently permit key-ID reuse or replacement.
- Historical evidence must retain immutable key-version identity after retirement/revocation.

### E. Authority source mutations versus trigger-maintained state

For every mutation trigger in `0001_canonical_authority.sql`, test the controlled caller's pre-lock set and the trigger's actual subsequent row locks:

- Principal status update: principal first; enumerate all affected memberships only after principal lock; lock affected tenants and memberships deterministically; lock all affected tenant_authority_state rows before updating principal status. Confirm trigger fan-out only updates already locked state rows.
- Membership insert/update/delete: lock required principal/tenant/membership rows, then tenant_authority_state before the source write. Include FK KEY SHARE locks on referenced principal/tenant rows.
- Membership-role mutation: lock principal/tenant/membership, catalogue singleton and role source row as required, then tenant state before the source write. Include FK checks for membership, role, and grantor.
- Tenant lifecycle update: tenant then tenant state before source update; tenant trigger must touch only the pre-locked state row.
- Catalogue source mutation: catalogue singleton before role/permission/role-permission rows and source write; catalogue trigger must update the already-locked singleton.

Run paired races for authorization-vs-revocation and mutation-vs-mutation, including overlapping multi-tenant principal revocations. Assert no deadlocks, no lock timeouts, exact epoch/version increments, and no mutation outside the intended tenant set.

### F. Audit/outbox atomicity

The audit enqueue trigger inserts an outbox row referencing the audit event. Test:

- Audit insert succeeds and outbox row commits atomically.
- Outbox insert failure aborts the audit insert and the originating authority mutation/epoch change.
- FK checks and audit/outbox indexes do not introduce an inverse lock dependency with authority or identity rows.
- No path writes an audit/outbox event first and then requests an earlier identity lock.
- Concurrent audit inserts for different tenants do not create avoidable cross-tenant lock cycles.

### G. Backend lifecycle and pooling

Test broker timeout, client cancellation, statement timeout, lock timeout, backend termination, network disconnect, transaction rollback, and pool reuse. Every failed path must release row/relation/advisory locks and leave no committed challenge consumption, binding, protected operation, or audit evidence inconsistent with the outcome. The next borrower of a pooled backend must not inherit transaction identity.


### H. Model A staged identity-write boundary

Model A is selected for design work only. These tests must prove the narrow preparatory-write exception without weakening the canonical authority pre-write rule.

- Challenge issuance may insert only the backend/xact-bound challenge before broker signing. Prove the insert has no trigger, FK action, audit/outbox side effect, or hidden lock on any canonical authority object.
- After assertion verification, challenge consumption must be a conditional single-use transition while the exact trust-anchor lock is held. Prove a concurrent verifier loses cleanly and cannot create a binding.
- Verified-binding creation may occur only after successful trust-anchor verification and challenge consumption, and before any principal, tenant, membership, catalogue, or tenant-authority-state lock is acquired.
- Prove challenge and binding operations never acquire a later lock class, and no preparatory identity write touches authorization decisions or authority audit/outbox.
- Prove every canonical authority mutation acquires its complete canonical lock set before its first authority write; the preparatory identity exception must not be callable as a general early-write bypass.
- Prove challenge issuance, challenge consumption, binding creation, protected operation, authorization decision, and required evidence remain in one explicit top-level transaction on one pinned backend. Force rollback, cancellation, timeout, backend termination, and connection loss at each phase; assert no committed challenge consumption, reusable binding, protected operation, or partial evidence remains.
- Run these schedules on PostgreSQL 16 and 17 under the intended least-privilege role boundary. Capture the actual lock graph and confirm the identity-to-authority class order is never inverted.

## 4. Test harness requirements

Run the same deterministic scenarios on PostgreSQL 16 and 17.

- Use at least two independent database sessions; use explicit advisory barriers or test harness synchronization, not arbitrary sleeps.
- Capture `pg_locks`, `pg_stat_activity`, wait_event_type/wait_event, backend PID, transaction ID, and the exact SQL statement/transaction phase.
- Record relation locks separately from tuple locks; include implicit FK, unique-index, trigger, and advisory-lock behavior.
- Use READ COMMITTED for the supported protocol. After a lock wait, issue a new command and prove it sees the committed winner's state.
- Set bounded lock_timeout, statement_timeout, and transaction deadlines. A timeout/deadlock is a test failure, not an acceptable pass.
- Run with least-privilege non-owner runtime roles for the actual API tests. Owner/superuser-only test paths do not prove runtime safety.
- Repeat concurrency schedules enough to detect nondeterministic failures, while keeping the core acceptance cases barrier-driven and reproducible.

Each test result must include: PostgreSQL version, schema revision, role, session schedule, expected lock mode, observed wait/lock evidence, winner/loser outcome, committed rows, rollback behavior, and assertion result.

## 5. Gate A exit criteria

Gate A remains open until all of the following are true:

1. The production identity schema, FK graph, unique constraints, triggers, and cleanup functions are concrete and reviewed.
2. The complete explicit and implicit lock graph is documented for verifier, revoker, rotation, cleanup, authority mutations, catalogue changes, and audit/outbox.
3. Verification holds a conflicting trust-anchor lock through the protected transaction, or an alternative revocation serialization mechanism is formally approved and tested.
4. Challenge single-use, cleanup, binding lifecycle, rollback, cancellation, and pool reuse pass deterministic tests.
5. Trigger-maintained tenant epochs and catalogue versions are pre-locked and proven deadlock-free under concurrent mutations.
6. Audit/outbox failure rolls back the source mutation and all associated version changes.
7. PostgreSQL 16 and 17 suites pass under least-privilege roles.
8. No unresolved test relies on an unlocked status read, FK KEY SHARE as a substitute for revocation serialization, caller-asserted identity, or unreviewed trigger side effects.

Until these criteria are met, keep the work docs/tests only. No production DDL, runtime grants, deployment, or merge is authorized.
