# Gate A production identity schema and ownership contract

**Status:** implementation design proposal; pending review. No production DDL, grants, deployment, merge, or release is authorized by this document.

Related: PR #310 (Production Tenant Assertion v1 API Contract), PRs #288–#309, and `docs/security/GATE_A_TRANSACTION_SCOPED_CHALLENGE_ADR.md`.

## 1. Purpose

Define a production ownership boundary for Tenant Assertion v1 trust anchors, transaction-scoped challenges, verified identity bindings, and protected verification entry points. This document deliberately does not copy the fixture migrations into the production migration directory.

The production implementation must preserve the canonical authority model and avoid conflating identity verification state with general tenant-control data.

## 2. Required ownership separation

The repository's migrator preflight already requires distinct NOLOGIN/NOINHERIT roles:

- `snarg_control_owner`: owner of canonical tenant/control-plane authority objects.
- `snarg_identity_owner`: owner of identity-verification objects and SECURITY DEFINER verification entry points.
- `snarg_migration_ledger_owner`: separately designated owner for the SQLx migration ledger.
- `snarg_control_migrator`: deployment-only LOGIN/NOINHERIT identity, with SET-only, non-inheriting membership in the two object-owner roles. It must not be a member of the ledger-owner role.
- Runtime identities: `snarg_api_runtime`, `snarg_broker_runtime`, `snarg_worker_runtime`, and `snarg_provisioning_runtime`; none may be a member of an owner, migrator, or ledger-owner role.

### Proposed schema boundary

Subject to approval, production identity objects should live in a dedicated `snarg_identity` schema owned by `snarg_identity_owner`, rather than placing identity tables in `snarg_control` merely because the current fixture does so.

The proposed ownership map is:

| Object class | Schema / owner | Rationale |
|---|---|---|
| Trust-anchor scopes and immutable revisions | `snarg_identity` / `snarg_identity_owner` | Verification trust state has a distinct lifecycle and privilege boundary. |
| Transaction-scoped challenge rows | `snarg_identity` / `snarg_identity_owner` | Challenge material and consumption are identity-verification state. |
| Verified assertion/binding evidence | `snarg_identity` / `snarg_identity_owner` | Only verified claims may cross into authorization; raw/unverified claims remain untrusted. |
| Protected issue and verify/consume functions | `snarg_identity` / `snarg_identity_owner` | Fixed-search-path SECURITY DEFINER API; narrow EXECUTE grants only. |
| Tenant, policy, membership, and canonical authority objects | Existing canonical schema / `snarg_control_owner` | Keep authorization policy ownership separate from cryptographic identity proof. |
| Audit/outbox and protected resource objects | Existing canonical ownership contract | Preserve the already approved authority/audit lock order and ownership. |

This is a proposal, not a claim that `snarg_identity` or any of these production objects currently exist.

## 3. Cross-schema call boundary

The identity owner must not become a general-purpose authority owner.

1. The identity verification function resolves and verifies the assertion and produces a minimal, typed, transaction-bound verified identity result.
2. The runtime must not be allowed to forge that result by inserting directly into an identity binding table or by calling a lower-level caller-key verifier.
3. Canonical authority evaluation remains owned by the canonical control-plane boundary. Any identity-to-authority handoff must use a reviewed protected function contract; it must not grant the identity owner broad table DML on authority tables.
4. Audit/outbox and protected work remain under their existing owners and protected entry points. No direct cross-schema table grants should be introduced as a shortcut.
5. The exact function-to-function EXECUTE graph, ownership, SECURITY DEFINER status, fixed `search_path`, and lock acquisition order must be catalog-tested on PostgreSQL 16 and 17.

The trust-anchor scope/revision locks must remain held through the top-level transaction. Challenge/binding identity locks follow trust-anchor locks. Canonical authority locks follow identity locks. Audit/outbox and protected resource locks follow the canonical authority contract. No helper may acquire these classes in reverse order.

## 4. Migration execution and ledger ownership: tested strategy

The SQLx 0.8.6 ownership question has a PostgreSQL integration-test answer. The selected strategy is a separately pre-created ledger schema and table, owned by `snarg_migration_ledger_owner`, with narrowly scoped access for the deployment migrator. The migrator is not a member of the ledger-owner role.

The existing `postgres_role_ownership` integration test exercises the SQLx 0.8.6 migrator using a distinct non-superuser LOGIN and proves the following on PostgreSQL 16 and 17:

- The ledger schema and `_sqlx_migrations` table are pre-created as `snarg_test_ledger_owner`.
- The migrator receives `USAGE, CREATE` on the dedicated ledger schema and `SELECT, INSERT, UPDATE, DELETE` on the pre-created ledger table. Schema `CREATE` is needed because SQLx executes its idempotent `CREATE TABLE IF NOT EXISTS` ledger bootstrap statement even when the table already exists.
- SQLx can acquire its session-level advisory lock, inspect the existing ledger, execute a transactional migration, and record the successful version through the same pinned migration connection.
- The ledger table remains owned by the ledger-owner role; the migration DDL executes under an explicit `SET LOCAL ROLE snarg_test_control_owner` in the migration transaction and restores the migrator identity before SQLx records the ledger row.
- The migrator is not a member of the ledger-owner role, has the required ledger DML privileges, and cannot ALTER the ledger table.
- The authority probe is owned by the control-owner role, not by the migrator. The production preflight separately rejects ledger-owner membership and unexpected role-membership paths.

This is the selected **bootstrap strategy A**. The ledger schema must be dedicated exclusively to SQLx metadata; do not place application objects in it. The bootstrap process must create the owner role, schema, and exact SQLx 0.8.6 ledger shape under the ledger owner, then grant only the privileges exercised above. The deployment runner must keep its existing one-connection lifecycle and must not switch to the ledger-owner role.

The ownership proof is a test-fixture result, not permission to provision production roles or grants. Before production use, retain the PG16/17 test and extend it as needed for any SQLx upgrade. The existing PostgreSQL migration suite separately covers checksum drift, dirty/missing versions, transactional rollback, concurrent runner contention, statement-timeout lock contention, and cancellation/connection-drop lock release. Production bootstrap execution and actual production credentials remain separate acceptance gates.

The production migrator must continue to fail closed when no approved production migration is embedded. It must never execute fixture SQL.

## 5. Production object invariants

The production migration design must enforce:

- All owner roles are NOLOGIN, NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, and NOBYPASSRLS.
- Runtime roles have no owner/migrator/ledger membership, no direct challenge/trust-anchor/binding table privileges, no sequence privileges, and no raw cryptographic verifier EXECUTE.
- SECURITY DEFINER functions use fixed `search_path`, schema-qualified object references, explicit owner, and PUBLIC revocations.
- Challenge rows store only the SHA-256 nonce digest, never raw nonce bytes.
- Challenge issue and consume occur within one caller-owned explicit top-level READ COMMITTED transaction and one pinned backend; database-derived PID and `xid8` are losslessly preserved.
- Trust-anchor revisions are immutable except one attributed terminal lifecycle transition. Active validity overlap for the same exact issuer/key-ID/audience tuple is rejected. Rotation overlap requires distinct key IDs while v1 has no signed key-version claim.
- Verification uses exact original signed bytes and exactly one eligible locked trust anchor.
- Rollback discards challenge and all dependent effects; retry uses a new challenge and signature; committed replay fails.
- No function commits, starts an autonomous transaction, or performs hidden transaction control.

## 6. Required migration slices

Implement in separately reviewable increments only after the ownership and ledger prerequisites are approved:

1. Bootstrap preflight and schema/role ownership assertions (validation only; no implicit role creation).
2. Identity schema, trust-anchor scope/revision tables, immutable/lifecycle triggers, and lock-safe resolver.
3. Digest-only transaction-scoped challenge table and protected issue/consume functions.
4. Protected original-byte trusted verifier that composes the canonical resolver and cryptographic primitive without exposing key material to runtime.
5. Verified binding evidence and a narrow handoff to canonical authority.
6. Privilege catalog assertions for every runtime role and every SECURITY DEFINER function.

Do not combine role creation, production grants, trust-anchor provisioning, and runtime rollout into one opaque migration.

## 7. Acceptance gate

For PostgreSQL 16 and 17, using a non-owner, non-superuser, non-`BYPASSRLS` runtime role, prove:

- Every object has the intended owner and schema.
- The migrator has only the explicitly allowed SET memberships; runtime roles have no unexpected incoming or outgoing membership paths.
- The migration ledger's actual owner and grants match the selected strategy.
- Runtime roles cannot SELECT/INSERT/UPDATE/DELETE/TRUNCATE protected identity tables, use their sequences, or execute unapproved functions.
- Runtime roles can execute only the narrow reviewed API functions.
- SECURITY DEFINER functions have fixed search paths and cannot be hijacked through temporary objects or caller-controlled schemas.
- Trust-anchor resolution and challenge consumption preserve the approved global lock order.
- Same-backend/same-top-level-transaction behavior, rollback, retry, replay, concurrent replay, expiry-after-lock-wait, cancellation, and broker timeout are tested.
- No fixture migration is embedded in or applied by the production migrator.

## 8. Explicit non-authorization

This is a proposed schema/ownership design. It does not create a production schema, migration, role, grant, trust anchor, challenge API, or runtime integration. It does not authorize merging PRs, deployment, or release.