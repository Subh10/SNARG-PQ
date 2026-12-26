# Canonical Authority Lock Acquisition Plan

Status: implementation design; not a runtime contract or production authorization API.

This plan translates `AUTHORITY_REVOCATION_CONCURRENCY_CONTRACT.md` into the pre-mutation lock sets required by the current `snarg_control` tables and triggers. It intentionally adds no SQL functions or runtime grants. It must be reconciled with the trusted transaction-bound identity protocol before executable SECURITY DEFINER entry points are introduced.

## 1. Combined identity and authority lock order

For a protected operation using Tenant Assertion v1, the complete lock order is:

1. **Trust-anchor rows**, ordered by exact immutable tuple (issuer, key ID, audience, record version).
2. **Challenge rows**, ordered by challenge ID.
3. **Verified-binding rows**, ordered by binding ID.
4. **Principal rows**, ascending `principal_id`.
5. **Tenant rows**, ascending `tenant_id`.
6. **Membership rows**, ascending `membership_id`.
7. **Global catalogue state**, the singleton `catalogue_state` row.
8. **Catalogue source rows**, in deterministic primary-key order.
9. **Tenant authority-state rows**, ascending `tenant_id`.

A transaction may omit classes it does not touch, but may not acquire a later class and subsequently request an earlier class. All locks remain held until the top-level transaction ends. The implementation uses one pinned PostgreSQL backend and the isolation behavior specified by the concurrency contract. A savepoint is not a substitute for the top-level transaction boundary.

### 1.1 Narrow Model A preparatory-write exception

Model A is selected for design reconciliation only. It permits exactly three isolated identity-state writes before the complete canonical authority lock set is acquired:

1. Challenge issuance before the broker signs the assertion.
2. Conditional single-use challenge consumption after assertion verification.
3. Verifier-owned binding creation after successful verification and challenge consumption.

These writes are not authority mutations and do not relax the requirement that every canonical authority mutation acquires its complete relevant authority lock set before its first authority write. Challenge consumption and binding creation must occur in the same explicit top-level transaction and pinned backend as the protected operation; neither may be committed separately.

This exception is valid only if challenge/binding tables have no trigger, FK action, cascade, deferred side effect, or audit/outbox path that acquires or mutates canonical authority rows. Preparatory identity writes must not touch principals, tenants, memberships, catalogue rows, tenant-authority state, authorization decisions, or authority audit. Runtime roles receive no direct identity-table access; only narrowly owned protected functions may access this state.

The identity lock prefix must be completed before the authority phase begins. The verifier resolves trust anchors from protected state; caller-supplied public keys or record versions are never authoritative. Trust-anchor revocation must serialize against verification for the full protected transaction. The binding is bound to the actual backend and top-level transaction, not merely to signed PID/XID claims.

Challenge issuance necessarily precedes trust-anchor verification because the broker signs after issuance. Analyze its actual PostgreSQL relation, tuple, FK, and trigger effects; do not infer lock inversion merely because trust-anchor verification follows the challenge INSERT. The corrected PostgreSQL challenge-lock review withdraws the earlier INSERT-only inversion claim. The full real-schema lock graph, including cleanup, lifecycle audit/outbox, and both revocation/verification winner orders, remains a PostgreSQL 16/17 acceptance requirement.

No cross-transaction binding, autocommit gap, backend switch, caller-asserted identity, or fixture-inserted binding is acceptable. Cancellation, timeout, backend termination, rollback, and pool reuse must leave no committed reusable challenge/binding state.


2. Tenant rows, ascending `tenant_id`.
3. Membership rows, ascending `membership_id`.
4. The singleton `catalogue_state` row, when the operation reads or mutates role/permission semantics.
5. Catalogue source rows (roles, permissions, role-permission bindings), in deterministic primary-key order.
6. Tenant authority-state rows, ascending `tenant_id`.

A transaction may omit lock classes it does not touch, but may not acquire a later class and subsequently request an earlier class. A function that discovers additional affected rows must restart its lock acquisition from the first class or fail closed; it must not append an out-of-order lock.

All row locks are held until the top-level transaction ends. The implementation must use one pinned PostgreSQL backend and the isolation behavior specified in the concurrency contract. A savepoint is not a substitute for the top-level transaction boundary.

## 2. Operation lock matrix

| Operation | Required pre-write locks | First write and trigger implications |
|---|---|---|
| Principal revocation | Target principal `FOR UPDATE`; enumerate memberships only after principal lock; affected tenants sorted `FOR UPDATE`; memberships sorted `FOR UPDATE`; tenant authority-state rows sorted `FOR UPDATE` | Update principal status only after all locks. Existing principal epoch trigger then updates already-locked tenant-state rows. |
| Membership provisioning | Acting principal and target principal sorted by ID; target tenant `FOR SHARE`; existing live membership episodes for target principal/tenant locked in deterministic order; tenant authority-state row `FOR UPDATE` | Check no active/suspended episode after target principal lock, then insert membership and append audit in same transaction. The principal lock serializes against principal revocation enumeration. |
| Membership suspension/revocation | Affected principal `FOR SHARE` or `FOR UPDATE` according to lifecycle operation; tenant `FOR UPDATE`; membership `FOR UPDATE`; tenant authority-state `FOR UPDATE` | Update membership status; epoch trigger updates the pre-locked tenant-state row. Revocation remains terminal. |
| Tenant suspension/disable | Tenant `FOR UPDATE`; tenant authority-state `FOR UPDATE` | Update tenant status only after both locks; tenant epoch trigger updates the pre-locked state row. |
| Membership-role grant/revoke | Actor and subject principal rows sorted; tenant row; membership row; catalogue singleton; referenced role source row; tenant authority-state row | Insert/delete membership-role binding only after all locks. Epoch trigger updates the pre-locked tenant state. Role status cannot change concurrently across the decision. |
| Catalogue role/permission mutation | Catalogue singleton `FOR UPDATE`; affected catalogue source rows in deterministic key order | Mutate catalogue source rows only after singleton lock. Existing catalogue trigger increments the already-locked singleton. |
| Authorization decision | Verified actor principal; verified tenant; membership; catalogue singleton; required catalogue source rows; tenant authority-state row | Evaluate exact operation against one stable snapshot, append decision evidence, and keep locks through the protected operation's transaction. |

The actor principal and subject principal may be the same row. Lock each distinct principal once, in ascending ID order.

## 3. Principal revocation linearization

The principal row is the serialization point for membership creation versus principal revocation.

- Revocation first: acquire principal `FOR UPDATE`; only then enumerate and lock all memberships. A concurrent provisioner must wait on the principal row and cannot create a membership that escapes the revocation enumeration.
- Provisioning first: provisioner holds the target principal lock through membership insert and audit commit. Revocation waits; after it acquires the principal lock, its subsequent membership enumeration sees the committed membership and includes that tenant in the revocation fan-out.
- For principals with memberships in multiple tenants, lock all affected tenant rows and membership rows in ascending stable-key order. Then lock all affected tenant authority-state rows in ascending tenant ID order before changing principal status.
- A principal revocation must not update principal status until the affected tenant set and all corresponding state rows are locked. Any lock timeout, cancellation, or audit failure aborts the whole transaction.

## 4. Catalogue serialization

Every operation that depends on effective role/permission state must lock `catalogue_state` before reading the catalogue rows whose semantics it relies on. A catalogue writer locks that singleton `FOR UPDATE` before it locks or changes role, permission, or role-permission rows. A role assignment or authorization reader takes `FOR SHARE` on the singleton before reading the relevant catalogue source rows.

This makes catalogue version and source-row semantics one serialized unit. The current AFTER triggers are safe only when the caller already owns the singleton lock before modifying the source row. Direct catalogue DML must remain unavailable to runtime identities.

## 5. Trigger compatibility requirements

The current AFTER triggers can remain only if every permitted mutation path pre-acquires the rows those triggers update:

- `bump_tenant_epoch()`: all affected `tenant_authority_state` rows must already be locked in ascending tenant ID order before the source mutation.
- Principal fan-out: affected memberships and tenants must be locked before the trigger's membership enumeration/update. The controlled revocation function must enumerate only after it has the principal lock.
- `bump_catalogue_version()`: `catalogue_state` must already be locked before any catalogue source row is mutated.
- Tenant creation is a special case because the tenant-state row is created by its AFTER INSERT trigger. Tenant creation must be an isolated provisioning transaction with a tenant-ID uniqueness serialization point and no pre-existing tenant-state row to lock.

If any trigger can be reached by an uncontrolled DML path, the lock protocol is not enforceable. Revoke direct DML from all runtime roles and expose only narrowly scoped controlled functions after identity binding and adversarial tests exist.

## 6. Identity and privilege prerequisites

No function in this plan may infer acting identity from caller-supplied issuer, subject, tenant, role, headers, environment, custom GUCs, or arbitrary SQL parameters. The eventual SECURITY DEFINER functions must read the protected verifier-owned binding for the current backend and top-level transaction, validate actor class and operation scope, and fail closed when no valid binding exists.

The current canonical migration has no such verifier binding table or complete verifier-to-authority integration. Therefore:

- Do not add broker/provisioner runtime grants yet.
- Do not expose the experimental caller-asserted `authorize_operation` prototype.
- Do not treat fixture-inserted identity-binding rows as end-to-end identity evidence.
- Keep all runtime authority table DML revoked until the actual verifier binding, controlled functions, and least-privilege tests are complete.

## 7. Required adversarial tests

Run against PostgreSQL 16 and 17 using separate sessions and non-owner, non-superuser, non-`BYPASSRLS` runtime roles:

1. Authorization obtains locks first; revocation blocks and commits afterward; the protected operation is ordered before revocation.
2. Revocation obtains locks first; authorization blocks and then denies against the post-revocation state.
3. Provisioning obtains principal lock first; principal revocation waits and then includes the new membership.
4. Principal revocation obtains principal lock first; provisioning waits and then fails because the principal is revoked.
5. Two overlapping principal revocations spanning multiple tenants complete without deadlock under deterministic lock ordering.
6. Catalogue mutation versus role assignment and authorization yields only a wholly old or wholly new catalogue view.
7. Audit/outbox failure rolls back authority mutation and epoch changes.
8. Cancellation, statement timeout, connection reuse, and transaction rollback leave no stale identity binding or partial lock/evidence state.
9. Lock acquisition is performed through the actual SECURITY DEFINER API; no test relies on superuser-only behavior for the path under test.

## 8. Known gaps in the current schema

- `authorization_decisions` does not yet persist the transaction ID, immutable decision/correlation identifiers, or complete verifier assertion evidence described by the architecture.
- The schema does not yet define the protected verifier binding or one-time challenge-consumption store.
- No controlled principal, tenant, membership, membership-role, or catalogue mutation functions exist.
- Existing triggers are reachable through owner/admin DML, so their presence alone does not enforce the lock protocol.
- Independent immutable audit export, checkpointing, outage policy, and signing/key custody remain separate production gates.

This plan is not evidence that the protocol is implemented. It is an implementation checklist and must be validated by executable multi-session tests before any production runtime privilege is granted.
