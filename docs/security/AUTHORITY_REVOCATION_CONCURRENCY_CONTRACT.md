# Canonical Authority Revocation and Authorization Concurrency Contract

**Status:** implementation contract for review; not an authorization API and not production approval.  
**Applies to:** the canonical `snarg_control` authority baseline introduced by the stacked authority-schema work.  
**Isolation profile:** explicit top-level PostgreSQL transaction at `READ COMMITTED`; one pinned backend for the complete protected operation.  
**Canonical namespace:** `snarg_control`. Experimental `aegis_authority` objects are out of scope.

## 1. Security property

The authority service must provide a serializable outcome for each protected operation relative to committed tenant, principal, membership, role-assignment, and permission-catalogue changes:

- If an authorization transaction obtains the required shared locks first, a conflicting revocation waits. The protected operation and its decision evidence either commit before the revocation, or roll back together.
- If a revocation obtains its required exclusive locks first, authorization waits and then evaluates the committed revoked/inactive state. It must deny.
- No transaction may commit a protected operation using a membership/principal/tenant state that was revoked before the authorization transaction acquired its authority locks.
- A failed protected operation, failed decision/audit write, cancellation, or transaction rollback must not leave a committed authorization decision that falsely records a successful operation.

This contract does not claim that an already-running operation is retroactively cancelled when a revocation begins. The serialization point is the acquisition of the complete authority lock set inside the protected transaction.

## 2. Transaction and snapshot requirements

1. The broker/runtime must begin an explicit top-level transaction on one pinned PostgreSQL backend.
2. The transaction isolation level for this profile is `READ COMMITTED`. Each authority read after a lock wait must execute as a subsequent SQL command so it receives a fresh command snapshot.
3. `REPEATABLE READ` is not supported for this protocol unless a future design adds explicit serialization-failure handling and retry semantics. A stale transaction snapshot must never be treated as current authority.
4. Do not release the transaction, change backend, use autocommit between challenge verification and protected work, or run the protected operation on a different connection.
5. Bound lock wait, statement duration, total transaction duration, and pool occupancy. A timeout or cancellation aborts the whole protected transaction; it is not a successful authorization outcome.

## 3. Global row-lock order

Every authorization or authority mutation path that touches more than one class of authority row must follow this order:

1. **Principal rows**, ascending `principal_id`.
2. **Tenant rows**, ascending `tenant_id` using deterministic bytewise ordering.
3. **Membership rows**, ascending `membership_id`.
4. **Global catalogue state**, the singleton `catalogue_state` row, when the operation reads or changes role/permission catalogue state.
5. **Catalogue source rows**, in deterministic role/permission key order, when a catalogue mutation or role assignment needs to lock them.
6. **Tenant authority state rows**, ascending `tenant_id`.

Within a class, acquire all required locks in the stated deterministic order. Never acquire an earlier class after acquiring a later class. Do not rely on planner row order: issue explicit ordered lock queries (or lock one key at a time in sorted order) and verify the order in integration tests.

Use `FOR SHARE` for the authority rows held stable by an authorization decision. Use `FOR UPDATE` for rows whose lifecycle or assignment is being changed. A mutation must retain its locks through the commit or rollback of the protected transaction.

### 3.0 Transaction-bound identity lock prefix and Model A preparatory-write exception

The transaction-bound identity protocol adds three lock classes before the canonical authority classes above:

1. **Trust-anchor rows**, ordered by the exact immutable tuple (issuer, key ID, audience, record version).
2. **Challenge rows**, ordered by challenge ID.
3. **Verified-binding rows**, ordered by binding ID.

When a protected operation uses a verified assertion, acquire every required identity lock in this prefix before acquiring any principal, tenant, membership, catalogue, or tenant-authority-state lock. Verification resolves the trust anchor from protected state; a caller-supplied public key or record version is never authoritative. Hold the revocation-conflicting trust-anchor lock through the top-level transaction. Consume the challenge exactly once, then create/lock the verifier-owned binding bound to the same PostgreSQL backend and top-level transaction ID. The authority phase must independently derive and lock its complete authority row set in the canonical order above.

**Model A is selected for design reconciliation only.** It permits only these isolated preparatory identity writes before the complete canonical authority lock set is acquired: (a) challenge issuance before broker signing; (b) conditional single-use challenge consumption after signature verification; and (c) verified-binding creation after successful verification and consumption. This is a narrow exception to the blanket “all locks before first write” wording, not permission for early authority writes. All three effects remain in the same explicit top-level transaction and pinned backend as authorization and protected work; none may be committed separately.

The exception is valid only if challenge/binding tables have no trigger, foreign-key action, cascade, deferred side effect, or audit/outbox path that acquires or mutates canonical authority rows. Preparatory writes must not touch principals, tenants, memberships, catalogue rows, tenant-authority state, decisions, or authority audit. Runtime roles receive no direct table access; only narrowly owned protected functions may access identity state. The identity prefix must be complete before the authority phase begins, and no later operation may request an earlier lock class.

Challenge issuance is the one preparatory phase that necessarily precedes trust-anchor verification because the broker signs after issuance. Its INSERT must be analyzed by its actual PostgreSQL relation/tuple/FK/trigger lock effects; do not infer an inversion merely from the later trust-anchor lookup. The corrected PostgreSQL lock-semantics review supersedes the withdrawn INSERT-only inversion claim. Test the real schema and both directions of the lifecycle/cleanup races on PostgreSQL 16 and 17.

No cross-transaction binding, autocommit gap, backend switch, caller-asserted identity, or fixture-inserted binding is acceptable. Cancellation, timeout, backend termination, rollback, and pool reuse must leave no committed reusable challenge/binding state. The combined order is therefore identity prefix (where applicable), then the complete canonical authority order; every authority mutation still pre-acquires all authority locks before its first authority write.

### 3.1 Authorization lock sequence

For a verified immutable identity and requested tenant:

1. Resolve the principal key from the validated issuer/subject or workload identity. The principal identity columns are immutable; this lookup is only key resolution, not proof of active status.
2. Lock the matching principal row `FOR SHARE`; then re-read and validate its current status and immutable actor class.
3. Lock the requested tenant row `FOR SHARE`; then validate current tenant status.
4. Resolve and lock the exact tenant membership row `FOR SHARE`; then validate active status and its validity window.
5. Lock `catalogue_state` `FOR SHARE` before evaluating active roles and exact resource/action permissions.
6. Lock the tenant's `tenant_authority_state` row `FOR SHARE`; record the epoch and catalogue version evaluated.
7. Evaluate the complete authorization predicate from current authority rows, append the decision evidence, and perform the protected operation before commit.

The principal, tenant, and membership locks prevent their corresponding lifecycle updates from committing across the authorization critical section. The catalogue and epoch locks stabilize the versioned policy view. Authorization must not trust an epoch supplied by the caller or assertion as a substitute for current-state checks.

### 3.2 Membership suspension/revocation and role-assignment mutation

1. Resolve the immutable principal and membership keys.
2. Lock the principal `FOR UPDATE`.
3. Lock the tenant `FOR UPDATE`.
4. Lock the membership `FOR UPDATE`.
5. Lock the tenant authority state row `FOR UPDATE`.
6. Apply the lifecycle/assignment change. The existing epoch trigger may update the already-locked state row in the same transaction.
7. Append the required audit event in the same transaction. Audit failure rolls back both the mutation and epoch change.

A role grant/removal must, after locking the membership, acquire `catalogue_state` `FOR SHARE`, lock the target role row `FOR SHARE`, and only then lock the tenant-authority state row `FOR UPDATE`. This prevents a grant from racing role deactivation and keeps the lock order consistent with catalogue changes. It must prove that the membership belongs to the locked tenant and must not bypass the canonical membership-role composite foreign key.

### 3.3 Principal suspension/revocation across tenants

1. Resolve the immutable principal ID.
2. Lock the principal row `FOR UPDATE` **before** enumerating memberships for the mutation.
3. With the principal lock held, enumerate its membership tenant IDs. No concurrent compliant membership-provisioning transaction can add a membership for that principal because provisioning must acquire the same principal lock first.
4. Lock all affected tenant rows `FOR UPDATE` in ascending tenant ID order.
5. Lock all affected membership rows `FOR UPDATE` in ascending membership ID order.
6. Lock all affected tenant-authority state rows `FOR UPDATE` in ascending tenant ID order.
7. Change principal status and append the audit event in the same transaction. The principal epoch trigger updates the already-locked state rows.

The principal-first rule is deliberate: it prevents a membership-provisioning race from adding a new tenant membership after the revoker has enumerated the affected tenants. Do not implement principal revocation as an update that discovers/locks tenant rows only after it has acquired a tenant lock.

### 3.4 Tenant suspension/disablement

Lock the tenant row `FOR UPDATE`, then its tenant-authority state row `FOR UPDATE`, then change lifecycle state and append audit evidence in the same transaction. This path does not acquire principal or membership locks and therefore does not invert the global order.

### 3.5 Role/permission catalogue mutation

Lock `catalogue_state` `FOR UPDATE` first, then lock the affected catalogue source rows in deterministic key order, then mutate and audit. Authorization locks `catalogue_state` `FOR SHARE` before evaluating catalogue rows. A role-assignment path locks `catalogue_state` `FOR SHARE` before locking its target role row. Catalogue mutation code must not acquire principal, tenant, or membership locks after taking the catalogue-state lock.

## 4. Trigger and schema implications

- The current `snarg_control` baseline advances tenant epochs from triggers after source-row changes. The controlled mutation functions must pre-acquire the corresponding tenant-authority state row in the order above; trigger execution then updates a row already held by the transaction.
- Principal revocation affects every tenant with a membership. The mutation path must lock the complete tenant and state-row set in deterministic order before changing principal status.
- The current DDL has no authorization function or trusted runtime grant. Do not add runtime grants until functions enforce this contract and end-to-end tests exercise them under non-owner roles.
- The current `authorization_decisions` table does not yet contain all transaction-binding fields required by the broader identity contract. Reconcile the required decision ID, transaction/correlation binding, and actor-class provenance before exposing an API.
- Audit event and outbox creation must remain atomic with the authority mutation. The outbox is not, by itself, proof of independent immutable audit export.

## 5. Required adversarial PostgreSQL tests

Tests must use independent connections and distinct least-privilege identities where the eventual runtime API is available. Use barriers or explicit lock handshakes, not sleeps. Apply bounded `lock_timeout` and `statement_timeout`; timeout is a failure.

### A. Authorization wins the race

1. Session A begins a transaction, acquires the full authorization lock set, writes a protected test operation and its decision evidence, and pauses before commit.
2. Session B attempts the corresponding principal, tenant, or membership revocation.
3. Assert B is blocked on the expected row lock and cannot commit.
4. Commit A; allow B to proceed and commit.
5. Assert the protected operation is ordered before the revocation and the audit/epoch state is consistent.

Run separately for tenant suspension, principal revocation, membership revocation/suspension, role removal, and permission deactivation.

### B. Revocation wins the race

1. Session B acquires the exclusive mutation lock set, changes status/assignment, and pauses before commit.
2. Session A attempts authorization and must block.
3. Commit B; allow A to continue.
4. Assert A observes the committed state and denies. It must not create a successful protected operation.

Run separately for tenant, principal, membership, role-assignment, and permission-catalogue changes.

### C. Principal membership-enumeration race

Race principal revocation against membership provisioning into another tenant. Prove the principal-first lock prevents a new membership from appearing outside the revoker's locked tenant set. Assert either provisioning commits before revocation and is included in the revocation, or revocation commits first and provisioning is denied.

### D. Multi-tenant lock ordering

Race revocation of principals with memberships in overlapping tenant sets. Acquire tenant and membership locks in sorted order. Assert no deadlock, no timeout, all expected epochs advance exactly once per affected logical mutation, and all audit records are present.

### E. Rollback, cancellation, and connection reuse

- Roll back after decision insertion but before protected operation commit; assert no decision/outbox/operation evidence survives incorrectly.
- Cancel a blocked authorization or revocation; assert the transaction is aborted and all locks are released.
- Reuse the pooled backend for a different principal and transaction; assert no identity binding or authorization state leaks.
- Force audit insertion failure; assert the authority mutation and epoch increment roll back.

### F. Isolation and policy-version behavior

- Assert the supported isolation level is `READ COMMITTED`.
- Demonstrate that every authority read after a lock wait is a fresh command snapshot.
- Race role/permission catalogue mutation with authorization and assert authorization observes either the complete old catalogue or complete new catalogue, never a mixed version.
- Verify exact operation scope and actor class; unknown or inactive permission keys deny.

## 6. Acceptance gates

This milestone is complete only when:

- The lock order is implemented in every controlled authorization and authority mutation function.
- PostgreSQL 16 and 17 tests prove both race outcomes for each revocation class.
- The principal-membership-enumeration race and overlapping multi-tenant lock-order test pass repeatedly with bounded timeouts.
- Audit and epoch updates are atomic with their corresponding state changes.
- Tests run under non-owner, non-superuser, non-`BYPASSRLS` runtime identities and do not rely on superuser behavior for the code path under test.
- A verifier-to-authority-to-protected-operation integration test uses the real transaction-bound identity binding, not a fixture-inserted binding row.
- No production runtime grants are issued before all of the above pass and independent review is completed.

## 7. Explicit limitations

This document defines a lock protocol and test contract; it does not implement authorization functions, membership provisioning, OIDC, workload authentication, signing, external audit export, or production key custody. The canonical DDL baseline remains a foundation only. Keep the stacked PRs draft and unmerged until the implementation and security review gates are satisfied.


## 8. Canonical DDL conformance audit (2026-12-23)

A source-level review of `services/snarg-pq-migrator/migrations/0001_canonical_authority.sql` against this contract found that the current migration is **not yet concurrency-contract compliant**. This is a blocking implementation prerequisite, not a passing implementation.

### Observed lock-order hazards

1. `bump_tenant_epoch()` is an AFTER-row trigger on tenant, principal, membership, and membership-role changes. It updates `tenant_authority_state` only after PostgreSQL has already locked and changed the source row. For principal changes it discovers affected tenants through an unlocked membership query and updates the state rows through an unordered `WHERE tenant_id IN (...)` operation. This does not establish the required principal → sorted tenant → sorted membership → catalogue → sorted tenant-state acquisition sequence.
2. `bump_catalogue_version()` is an AFTER-row trigger on roles, permissions, and role-permission rows. It updates `catalogue_state` after the source catalogue row is already locked. That is the reverse of the contract's catalogue-state-before-catalogue-source order unless the caller pre-acquires the complete required lock set.
3. The migration deliberately exposes no controlled authorization or provisioning functions. Consequently, there is currently no canonical code path that pre-acquires the complete lock set, serializes principal revocation against concurrent membership creation, or guarantees that every mutation follows the contract.
4. The existing PostgreSQL schema test exercises lifecycle updates as an administrator. Those checks establish trigger effects and constraints, but they do not prove lock ordering under the least-privilege runtime identity or under concurrent PostgreSQL sessions.

### Required implementation approach

- Keep all runtime table privileges absent while this work is incomplete.
- Add controlled SECURITY DEFINER entry points only after their identity source is the protected, transaction-bound verifier binding. Never accept caller-provided issuer/subject/tenant as proof of the acting identity.
- Each entry point must acquire every relevant lock in the contract's global order **before** the first authority/catalogue mutation. For principal revocation, lock the principal first, enumerate memberships only after that lock, then lock affected tenants and memberships in deterministic order, followed by catalogue state if required and tenant authority-state rows in deterministic order.
- Catalogue mutation entry points must lock the singleton `catalogue_state` row before locking or changing catalogue source rows. The existing AFTER triggers may only be retained if the caller has already acquired the trigger-updated version row; otherwise replace them with an explicit, audited version-update mechanism.
- Membership provisioning must lock the target principal before checking for a live episode or inserting a membership, so principal revocation cannot enumerate an incomplete membership set.
- Add multi-session tests that prove lock acquisition order and both authorization-first/revocation-first outcomes on PostgreSQL 16 and 17. Include overlapping multi-tenant principal revocations, concurrent membership provisioning, catalogue mutation versus role assignment, rollback, cancellation, and pool-connection reuse.
- Test the actual SECURITY DEFINER path under non-owner runtime roles. Administrator-only fixture DML is not acceptance evidence.

### Gate status

The schema and trigger definitions are a baseline only. No revocation or authorization function should be added by simply copying the experimental `aegis_authority`/PR #179 implementation. The PR #179 prototype is useful as a test-design reference, but its caller/identity and schema assumptions are not the canonical `snarg_control` implementation. The next implementation PR must first establish the controlled lock-acquisition layer and adversarial tests; runtime grants remain prohibited until those tests pass and the trusted transaction-bound identity integration is real.
