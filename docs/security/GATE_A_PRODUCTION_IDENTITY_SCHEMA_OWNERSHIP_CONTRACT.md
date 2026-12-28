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

## 4. Migration execution and ledger ownership: unresolved prerequisite

There is a material ownership question that must be resolved before adding production migrations:

- The migrator preflight requires `snarg_control_migrator` to have SET-only membership in `snarg_control_owner` and `snarg_identity_owner`.
- It explicitly rejects membership in `snarg_migration_ledger_owner`.
- SQLx normally creates and updates its migration ledger using the effective role of the migration connection. Therefore the current role contract does not, by itself, establish that the SQLx ledger is owned by `snarg_migration_ledger_owner`.

Do not silently grant ledger-owner membership or claim ledger separation is implemented. Before the first production migration, choose and test one explicit ledger strategy:

A. A narrowly scoped bootstrap step creates the ledger schema/table under `snarg_migration_ledger_owner` and grants only the exact ledger operations required to the migrator, without granting the migrator SET ROLE to the ledger owner; or

B. A separately reviewed runner design creates/updates the ledger under a dedicated, auditable role transition that does not weaken the current no-membership invariant.

The selected strategy must be verified against SQLx 0.8.6 behavior, including advisory-lock ownership, migration transaction behavior, checksum validation, dirty/missing versions, and concurrent runners. Until then, the README's statement that the ledger has a separate owner is a desired contract, not proven implementation.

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