# Production Authority Schema Reconciliation — Review Gate

**Status:** implementation review artifact; no production DDL, grants, migration, merge, or deployment authorization.  
**Branch:** `security/production-tenant-authority-integration`  
**Scope:** review the test-only canonical authority fixture against the production identity-binding bridge, canonical schema design, and lock-acquisition contract before writing migration 0005.

## 1. Decision

Do not promote `tests/fixtures/canonical_authority_migrations/0001_canonical_authority.sql` into the production migrator. It is a useful logical baseline, but it is not a production migration. The first production authority migration must be authored as a separately reviewed implementation and must preserve the same-database, one-top-level-transaction boundary established in PR #318.

The production schema will be owned by the pre-provisioned NOLOGIN `snarg_control_owner`. The migration role must use its existing SET-only capability; the migration must not create roles, alter role memberships, or grant runtime access.

## 2. Reconciliation gaps that block direct promotion

1. **Decision evidence is incomplete.** The fixture's `authorization_decisions` lacks the backend PID/top-level `xid8`, consumed challenge reference, verifier assertion decision ID, trusted-anchor identity/version, and complete verified actor issuer/subject. Production evidence must correlate to the exact identity binding for the current transaction without storing raw assertion, signature, nonce, token, or key bytes.
2. **Membership grant attribution is incomplete.** A nullable `grantor_principal_id` alone is insufficient. Grant/revoke operations must derive the acting principal and actor class from the verifier-owned binding and record issuer/subject, decision, reason, and correlation atomically.
3. **Epoch triggers do not enforce the lock protocol.** The fixture's trigger functions can update tenant-state rows or the catalogue singleton after source-row mutation. They do not prove that callers acquired the canonical principal → tenant → membership → catalogue → tenant-state lock order first. Production must keep direct runtime DML unavailable and expose no mutation function until its pre-lock set is complete and tested.
4. **Principal revocation fan-out needs an explicit controlled path.** A trigger that discovers memberships and increments tenant epochs is not a substitute for locking the principal first, then enumerating/locking all affected memberships, tenants, and tenant-state rows in deterministic order. Otherwise provisioning and revocation can race or deadlock.
5. **Catalogue serialization is caller-dependent.** The fixture increments catalogue version after role/permission changes, but does not itself ensure the singleton row was locked before reading or changing catalogue source rows. Production catalogue mutation and authorization APIs must acquire that lock before source rows.
6. **Audit/outbox boundaries need hardening.** The fixture enqueues an outbox row from an audit trigger, but does not define the independently authenticated exporter contract, outbox mutation ownership, immutable export checkpoint, or idempotent ordered delivery semantics. The first migration may establish append-only evidence tables and trigger wiring, but must not imply tamper-proof audit against superusers or authorize an exporter/runtime.
7. **SECURITY DEFINER ownership and execution must be explicit.** Every trigger/helper function needs a reviewed owner, fixed safe search path, revoked PUBLIC execution, and catalog assertions. The fixture's presence of SECURITY DEFINER alone does not establish the intended ownership/privilege boundary.
8. **Tenant/principal lifecycle and epoch semantics need exact constraints.** Disabled tenants and revoked principals/memberships are terminal; tenant/principal identity and actor class are immutable; re-provisioning after revocation creates a new membership episode. Each access-affecting mutation must advance the appropriate epoch in the same transaction, with tests proving no missed or duplicate fan-out.
9. **The binding contract must be consumed, not copied from caller input.** Authority functions must select `snarg_identity.verified_tenant_assertion_bindings` using both `pg_backend_pid()` and `pg_current_xact_id()`. Caller parameters/GUCs cannot supply tenant, issuer, subject, actor class, membership, epoch, role, or decision identity.

## 3. Production migration 0005 minimum schema scope

The first production authority migration should create the separately owned `snarg_control` schema and reconciled base relations only:

- tenants and tenant authority state;
- immutable principals and retained membership episodes;
- roles, exact resource/action permissions, role-permission mappings, and tenant-scoped membership-role assignments;
- catalogue singleton/version;
- append-only authorization decisions with transaction/challenge/verifier correlation fields;
- append-only authority audit and transactional audit outbox.

It must include bounded identifier/check constraints, restrictive foreign keys, partial uniqueness for one live membership episode, immutable/terminal lifecycle guards, and catalog-level owner/ACL assertions. It must issue **no runtime table or function grants** and must not expose provisioning or authorization SECURITY DEFINER APIs in this schema-only slice.

The outbox's operational export/checkpoint API, provisioning workflows, dual-control, break-glass, and global operator bootstrap remain separate reviewed work. Do not invent a default administrator or universal super-admin.

## 4. Required tests before the schema slice is considered complete

- Clean PG16 and PG17 application through the actual restricted migrator role and SQLx ledger.
- Exact object owner, role attributes/membership edges, schema/table/sequence/function ACLs, default privileges, SECURITY DEFINER flags, and fixed search paths.
- Runtime roles cannot use schema, read/write tables, access sequences, execute helpers, create shadow objects, or SET ROLE into owners.
- Constraints and lifecycle guards: immutable tenant/principal/actor class, terminal disabled/revoked states, retained membership episodes, exact composite tenant-membership references.
- Append-only decision/audit protections and atomic audit-to-outbox insertion; injected outbox failure rolls back the audit insertion.
- No runtime grants and no callable authorization/provisioning API in this migration.

## 5. Next sequence

1. Implement migration 0005 as production-authored DDL under `snarg_control_owner`, not a fixture copy.
2. Add a dedicated PostgreSQL 16/17 migration/ACL acceptance test for that migration.
3. Reconcile the lock plan with the eventual controlled authorization API before adding that API.
4. Only then implement transaction-bound authorization, decision/audit/outbox atomicity, and protected-operation enforcement.

This review is a guardrail for the next implementation slice. It is not evidence that production tenant authority is complete or production-ready.
