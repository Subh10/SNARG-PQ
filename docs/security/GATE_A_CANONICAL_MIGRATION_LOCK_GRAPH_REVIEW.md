# Gate A Canonical Migration Lock-Graph Review

Status: review finding and design recommendation only. No production identity migration, controlled API, grants, deployment, release, or merge is authorized.

Reviewed against `services/snarg-pq-migrator/migrations/0001_canonical_authority.sql` at the Gate A reconciliation branch revision.

## 1. Disposition

The canonical migration is a useful authority data-model baseline, but it is not yet a complete transaction-bound authorization implementation. The existing Gate A lock-primitives workflow is fixture-level evidence only. It does not apply this migration as the subject of the full identity/authority race suite, invoke production controlled functions, or prove least-privilege runtime behavior.

Gate A remains OPEN.

## 2. Trigger write sets that controlled callers must pre-lock

The migration has implicit writes after source-table mutations:

| Source mutation | Trigger side effect | Required implication |
|---|---|---|
| tenant INSERT | inserts `tenant_authority_state` | Provisioning must account for creation of the state row in the same transaction. |
| tenant UPDATE | updates `tenant_authority_state` | Acquire the tenant state row before the tenant source write. |
| principal status UPDATE | finds all memberships for the principal and updates their tenant state rows | Resolve affected tenants from protected membership data and lock every state row in deterministic tenant-ID order before the principal write. |
| membership INSERT/UPDATE/DELETE | updates the membership tenant's authority-state row | Lock the affected tenant state row before the membership source write. |
| membership_roles INSERT/UPDATE/DELETE | updates state rows for OLD/NEW tenant IDs | Resolve and pre-lock all affected tenant state rows, sorted, before the role-binding write. |
| roles / permissions / role_permissions mutation | increments the singleton catalogue version | Lock `catalogue_state(singleton=true)` before the first catalogue source write. |

The triggers do not enforce this pre-lock protocol themselves. A direct write that reaches an AFTER trigger and only then requests a later lock can violate the intended global order or deadlock with a controlled path. Runtime roles therefore must not receive direct table-write privileges.

## 3. Foreign-key lock implications

Foreign-key checks can acquire key-share locks on referenced rows. The migration includes, among others:

- `memberships` references tenants and principals.
- `membership_roles` references roles, memberships, and optional grantor principals.
- `authorization_decisions` references tenants, principals, and memberships.
- `authority_audit` references tenants.
- `authority_audit_outbox` references audit events.

These checks are additional implicit lock edges; they are not visible in the application SQL's explicit `FOR UPDATE` list. The controlled API must first acquire the complete protected row set in the approved deterministic order, then perform writes whose FK checks revisit already-held rows. It must not rely on FK check order to establish the protocol.

In particular, role-binding writes and decision-evidence writes must pre-lock both the membership/principal/tenant rows and the referenced catalogue rows before insertion. The exact FK lock modes and resulting waits must be demonstrated on PostgreSQL 16 and 17 using the real schema.

## 4. Required lock-graph proof

The current proposed order is a candidate, not yet proven for all paths:

1. Trust-anchor rows, ordered by immutable key tuple.
2. Challenge rows, ordered by challenge ID.
3. Verified-binding rows, ordered by binding ID.
4. Principal rows, ascending principal ID.
5. Tenant rows, bytewise tenant ID.
6. Membership rows, ascending membership ID.
7. Catalogue-state singleton.
8. Catalogue source rows, deterministic primary-key order.
9. Tenant authority-state rows, ascending tenant ID.

Before accepting it, enumerate explicit row locks, FK key-share locks, unique-index conflicts, trigger updates, audit/outbox inserts, cleanup, and worker interactions for every operation. Verify that all rows updated by AFTER triggers are pre-locked before the first source write. For multi-tenant principal revocation and role-binding changes, ordering must be explicit and independent of query-plan row order.

The outbox trigger inserts an outbox record as part of the audit insert transaction. Test this alongside any exporter/worker path: the migration alone cannot establish whether a worker ever locks outbox and then requests audit or authority rows in reverse order.

## 5. Evidence-contract observations

- `authorization_decisions` currently has no `transaction_id` or immutable verifier-evidence columns. Do not adapt the experimental bridge's incompatible insert.
- The decision's tenant/principal/membership foreign keys make pre-locking mandatory before evidence insertion.
- `authority_audit` requires non-null actor issuer and subject even when `actor_type='system'`. The global key-lifecycle contract must define stable, non-secret system actor identifiers or revise this schema deliberately; do not invent values at runtime.
- Audit-to-outbox atomicity is provided by the AFTER INSERT trigger, but failure injection must prove rollback of the decision, audit, outbox, challenge/binding, and protected mutation together.
- The audit table permits nullable tenant attribution, but its actor columns and event contract still require explicit global-event semantics.

## 6. Recommended decisions for the next design revision

These are recommendations for review, not production approvals:

1. Use PostgreSQL `xid8` from `pg_current_xact_id()` as the top-level transaction identifier. Keep it separate from `decision_id` and `correlation_id`; do not fabricate values for historical decisions.
2. Store a SHA-256 digest of the exact canonical signed assertion bytes, with an explicit assertion encoding/version identifier. Do not retain full signed assertions by default; reassess only with a documented incident-response need, data-minimization rationale, encryption, access, and retention controls.
3. Use an immutable monotonically increasing key-record version (for example, `bigint`) within the issuer/key/audience tuple. Define legacy rows as `legacy_unverified`; never synthesize verifier evidence during backfill.
4. Distinguish expected authorization denial from infrastructure failure. A denial may commit only its denial decision/audit evidence in a transaction that performs no protected mutation; verifier, database, audit, outbox, or protected-operation failures roll back the complete transaction.
5. Keep the audit target tuple (`target_type='authorization_decision'`, `target_id=decision_id`) unless a demonstrated integrity requirement justifies a typed reference. Do not add a generic FK that breaks lifecycle events or creates a lock cycle.
6. For global trust-anchor lifecycle events, use `tenant_id IS NULL`, an explicitly defined system actor identity only when no attributable operator/service exists, and a stable correlation ID. Never place private key material in audit or outbox payloads.
7. Treat the proposed lock order as provisional until the full production-schema race suite passes on PostgreSQL 16 and 17 with non-superuser roles.

## 7. Acceptance work still required

- Apply the exact canonical migration in the disposable PG16 and PG17 harness.
- Implement only disposable fixture functions until the production identity migration and API are separately reviewed.
- Add deterministic schedules for principal revocation versus verification, membership revocation versus authorization, tenant state changes, membership-role changes, catalogue mutations, key lifecycle versus verification, challenge cleanup/replay, and audit/outbox exporter interaction.
- Assert expected blockers using `pg_locks` and `pg_stat_activity`; capture backend PID, top-level xid, SQLSTATE, and final committed state.
- Force audit insert and outbox insert failures independently and prove full rollback.
- Prove direct runtime table access is denied and controlled operations are the only write path.
- Exercise cancellation, statement timeout, backend termination, transaction rollback, and pool connection reuse.

Gate A cannot close on fixture primitive success alone. It closes only after the reviewed controlled functions and exact production schema pass the complete acceptance suite.
