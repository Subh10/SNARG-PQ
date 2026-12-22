# PostgreSQL v1 Deployment Profile Decision

**Status:** selected implementation baseline for the first shared-pool SaaS profile; production DDL and rollout remain unapproved.  
**Applies to:** the dedicated `snarg-pq-runtime`, deployment migrator, and the canonical `snarg_control` authority.  
**Decision owner:** SNARG-PQ project.  
**Related:** `AUTHORITY_SCHEMA_RECONCILIATION_DECISION.md`, `SNARG_CONTROL_AUTHORITY_SCHEMA_AND_PRIVILEGE_DESIGN.md`, and `CANONICAL_POSTGRESQL_MIGRATION_AND_DEPLOYMENT_MODEL.md`.

## 1. PostgreSQL compatibility baseline

- PostgreSQL **16 is the minimum supported version** for the first shared-pool profile.
- PostgreSQL **17 is an additional required CI compatibility target** before the first production release.
- PostgreSQL 14 and 15 are not part of the initial support promise. A future request to support them requires the complete migration, privilege, transaction-binding, and adversarial test matrix on those versions.
- The first release must not depend on an extension merely because it is available in the disposable pgsodium proof of concept. The production verifier primitive and supported managed-provider matrix remain separate approval gates.
- The version matrix is not a claim that any managed PostgreSQL provider, pooler, or extension combination has been certified.

## 2. Initial authority placement

For the first shared-pool profile, place `snarg_control` in the **same PostgreSQL database** as the tenant application data, in its own schema with dedicated ownership and privilege boundaries.

This is an operational starting point, not a claim that a schema is a separate security or network boundary:

- `snarg_control` is owned by a dedicated `NOLOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOREPLICATION`, `NOBYPASSRLS`, `NOINHERIT` owner role.
- Tenant application roles receive no direct schema/table access to `snarg_control`.
- Broker, API, verifier, provisioning, migration, and audit-export identities remain distinct. No runtime login is a member of an owner or migration role.
- Runtime authorization is exposed only through narrowly scoped, reviewed functions/repositories. No caller-settable GUC, request header, tenant claim, or function parameter establishes identity.
- The first profile must prove effective privileges using distinct non-superuser LOGIN identities, not only `SET ROLE` simulations.
- Database administrators and superusers remain outside the application threat boundary and must be controlled operationally.

A dedicated authority database is deferred. Reconsider it if provider/network controls, regulatory isolation requirements, independent scaling, or operational blast-radius evidence show that schema-level separation is insufficient. Any move must preserve the same verified identity and transaction semantics; it is not an automatic follow-on.

## 3. Migration execution and ownership

- Production DDL lives under the standalone migrator's dedicated embedded migration directory. It must not be copied into `experiments/rustls-hybrid-tls13/migrations/postgresql/` or the experimental `aegis_authority` path.
- The application runtime never applies migrations and has no migration credential or DDL privilege.
- Bootstrap provisioning creates and validates required database roles before the migration runner executes. The migration stream does not create LOGINs, alter role attributes, grant runtime owner membership, or silently repair unsafe roles.
- The deployment migrator is a short-lived, non-superuser LOGIN. It may assume only the exact non-login schema-owner role needed for reviewed DDL. Runtime identities cannot assume that role.
- The SQLx 0.8.6 migration ledger must remain compatible with SQLx's built-in checksum/lock behavior. Its ownership and schema placement are not considered settled until an integration test proves that migrations execute as `snarg_control_owner` while the ledger remains writable by the narrowly scoped deployment identity, without granting runtime access or transferring schema ownership to the migrator.
- Do not create a custom ledger shape or add provenance columns to SQLx's table. Deployment artifact digest, deployment ID, runner identity, target environment, and resulting version belong in immutable deployment attestations.
- The runner fails closed on missing/unsafe roles, wrong database/version, unexpected existing objects, checksum mismatch, dirty or missing migrations, timeout, and ownership/ACL mismatch.

## 4. Required acceptance tests

The production migration PR must add tests against clean disposable PostgreSQL 16 and 17 databases. Tests must use separate LOGIN identities for bootstrap, migrator, broker, API, verifier, provisioner, and read-only audit access where applicable.

At minimum:

1. Clean install and idempotent rerun on both supported versions.
2. Exact owner role attributes, schema/table/function ownership, role-membership edges, default privileges, PUBLIC grants, and effective ACLs.
3. Migrator can apply reviewed DDL but cannot create roles, databases, or superuser-equivalent access; runtime roles cannot SET ROLE to any owner or migrator role.
4. SQLx ledger/migration-owner split works with the actual SQLx 0.8.6 runner and fails closed for unsafe ownership.
5. Immutable issuer/subject/principal class, tenant-aware composite foreign keys, terminal revocation, and re-provisioned membership episodes.
6. Authorization decisions and audit evidence are transactionally consistent; audit failure rolls back authority mutation and version increments.
7. Tenant, principal, membership, role assignment, and permission-catalogue changes serialize correctly with concurrent authorization. A protected operation must not pass after a revocation has committed.
8. Cross-tenant, suspended, revoked, expired, future-dated, wrong-actor-class, unknown-operation, inactive-role, and insufficient-permission cases deny.
9. Broker/API direct table access and provisioning writes are denied; only exact approved function execution is granted.
10. Lock contention, statement timeout, cancellation, connection drop, rollback, retry, restore consistency, and pooler transaction-pinning behavior.
11. A live catalog attestation is emitted for each supported deployment profile and compared with the expected least-privilege manifest.

## 5. Decisions deliberately not made here

This profile does not choose a cloud provider, managed PostgreSQL service, connection pooler, OIDC issuer, KMS/HSM, audit-export destination, workload identity provider, or production verifier extension. Those choices require explicit deployment evidence and separate review.

It also does not authorize production DDL, production credentials, live database changes, merging PRs, changing `main`, or deploying customer infrastructure.

## 6. Implementation order

1. Implement bootstrap-role preflight and prove the SQLx 0.8.6 migration/ledger ownership split on PostgreSQL 16 and 17.
2. Author fresh canonical `snarg_control` production DDL under the standalone migrator.
3. Add catalog-level ACL/ownership assertions and adversarial authority tests.
4. Obtain independent PostgreSQL security review of DDL and revocation linearization.
5. Only then implement the read-only tenant identity repository and connect it to a fully validated OIDC/session path.
