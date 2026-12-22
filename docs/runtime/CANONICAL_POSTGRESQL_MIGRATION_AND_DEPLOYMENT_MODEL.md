# Canonical PostgreSQL Migration and Deployment Model

**Status:** implementation design proposal; not production DDL, not a deployment authorization, and not approval to alter a live database.  
**Applies to:** first shared-pool PostgreSQL SaaS profile and the dedicated `snarg-pq-runtime`.  
**Canonical authority:** `snarg_control`. The experimental `aegis_authority` schema and migrations 0015/0018/0019 are explicitly excluded.

## 1. Decision and boundaries

Use a dedicated, one-shot deployment migration process based on the repository's pinned SQLx 0.8.6 PostgreSQL stack. The application runtime must never run migrations at startup and must not possess migration credentials, schema-owner membership, CREATEROLE, CREATEDB, or DDL privileges.

Use separate trust identities:

- **Bootstrap administrator:** environment/platform provisioning only. Creates database-level NOLOGIN roles, the one-time migrator LOGIN, and deployment-specific LOGIN roles; configures network/TLS, secret delivery, and role memberships. It is not an application identity and is not used for routine migrations.
- **`snarg_control_owner`:** NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS, NOINHERIT. Owns only the canonical `snarg_control` schema and its authority objects. No runtime role is a member.
- **`snarg_migration_ledger_owner`:** separate NOLOGIN owner of the migration ledger schema/table. It has no authority-table privileges.
- **Deployment migrator LOGIN:** short-lived, environment-specific credential held only by deployment automation. It is non-superuser and has no runtime use. It receives only the narrowly provisioned ability to SET ROLE to the control schema owner while applying reviewed DDL, plus the minimum ledger read/write capability. Membership is non-inheriting and is not granted to application identities. Revoke/rotate the credential after deployment where the platform supports ephemeral credentials.
- **Capability groups:** separate NOLOGIN groups for broker, API, worker, provisioning, verifier, and audit export. Deployment-specific LOGINs are members only of the capability groups required by their process. Capability groups are not owners and receive no general DDL.
- **Runtime LOGINs:** distinct credentials/pools for API and broker where they are separate processes. No runtime login is a member of an owner or migrator role. No shared login across independent worker identities where attribution matters.

The bootstrap administrator provisions roles and membership outside the migration stream because PostgreSQL role creation and role membership are cluster/database administration concerns. A schema migration must fail closed if required roles are absent or have unsafe attributes; it must not silently create or repair privileged login identities.

## 2. Migration runner and immutable history

Add a dedicated deployment-only migration entry point using SQLx 0.8.6 migrations, not application startup hooks. Enable only the SQLx features required for the embedded migrator and PostgreSQL driver. Pin the migration dependency to the workspace's reviewed SQLx version.

- Store canonical migrations under a new, clearly named production path such as `database/postgresql/migrations/`; do not reuse or extend `experiments/rustls-hybrid-tls13/migrations/postgresql/`.
- Embed migrations into the deployment runner at build time. The runner must print the target environment/database identity and planned migration versions, but never print connection URLs, passwords, tokens, or secret values.
- Use SQLx 0.8.6's PostgreSQL migration lock and checksum validation; do not implement a second competing lock. The pinned driver acquires a database-scoped **session-level** advisory lock with blocking `pg_advisory_lock`, derived from the current database name. It does not provide a built-in lock-wait timeout. Set a bounded, connection-local PostgreSQL `statement_timeout` before calling the migrator to bound the advisory-lock statement, and also enforce an overall deployment deadline. Test lock contention, timeout, connection cancellation, and lock release. PostgreSQL `lock_timeout` alone is not sufficient for this advisory-lock wait.
- SQLx 0.8.6's built-in `_sqlx_migrations` ledger records version, description, install timestamp, success, checksum, and execution time; it does **not** record runner/build identity. Preserve artifact digest, runner identity, deployment ID, target environment, and resulting migration version in the deployment platform's immutable release/deployment attestation (or a separately reviewed companion record). Do not alter SQLx's built-in table shape. Never edit an applied migration. Correct mistakes with a new forward migration.
- A checksum mismatch, unknown future version, dirty/incomplete migration, lock timeout, missing prerequisite role, or unexpected object owner is a hard deployment failure. No automatic repair, baseline stamping, or skip-on-error behavior.
- Each migration is transactional unless a documented PostgreSQL operation requires a non-transactional migration. Such exceptions require a separate reviewed procedure and explicit recovery test.
- Use a bounded lock wait and deployment deadline. The runner must not start two migrations concurrently; a second runner waits only within the configured bound and otherwise exits nonzero.
- Migration output is structured and redacted. Preserve SQLSTATE and migration version in protected deployment logs; do not expose raw database errors to end users.

SQLx's `_sqlx_migrations` table is the initial migration history mechanism; do not fork or customize its schema. Keep build/artifact provenance in deployment attestations rather than inventing columns in SQLx's ledger. SQLx 0.8.6 records SHA-384 migration checksums and validates already-applied migrations against the embedded migration source; it rejects dirty migrations and applied versions missing from the source unless the caller explicitly enables ignore-missing (which this runner must never do). PostgreSQL applies each normal migration and its success row transactionally; a migration marked `-- no-transaction` is a separate exceptional path and must be prohibited in the first production baseline unless separately reviewed. Integration tests must pin these behaviors to SQLx 0.8.6.

## 3. Ownership and execution sequence

1. Platform bootstrap provisions the database, TLS/network controls, required NOLOGIN roles, the short-lived migrator LOGIN, and the exact non-inheriting role membership needed to SET ROLE to `snarg_control_owner`. It provisions no application grants by default.
2. The migration runner connects with certificate-verified TLS and a deployment-only secret. It checks server version/provider, database identity, role attributes, membership edges, and absence of conflicting schema/ledger objects before applying anything.
   - The implemented bootstrap preflight is read-only and fail-closed: it requires PostgreSQL 16+, validates the canonical owner/ledger-owner/migrator and API/broker/worker/provisioning capability roles, requires the migrator's owner membership to be non-inheriting and SET-only, rejects runtime membership in owner/migrator roles, and rejects migrator membership in the ledger-owner role. It never creates or repairs roles. Provider identity and schema/catalog checks remain follow-up gates.
3. The runner creates or validates the separately owned migration ledger using its narrowly scoped ledger capability.
4. The runner must ensure the migration SQL executes with the intended owner role while the `_sqlx_migrations` bookkeeping remains writable by its narrowly scoped migration identity. This role/ledger split must be proven with a real PostgreSQL integration test before adopting it; do not assume `SET ROLE` placement or table-creation privileges work as intended. Migrations must not grant owner membership to runtime roles or change the owner role's attributes.
5. The runner verifies object owners, schema ACLs, default privileges, function owners/search paths, PUBLIC grants, and runtime effective privileges after application.
6. Deployment automation closes the migration connection, revokes or expires the temporary migrator credential, and records the resulting schema version and artifact digest.

Do not transfer schema ownership to the migrator LOGIN. Do not make the migrator a permanent member of application capability roles. Do not let runtime processes invoke the migration entry point.

## 4. Clean install, upgrade, and recovery contract

The first production baseline is a clean-install baseline; no existing experimental database is implicitly eligible for in-place conversion.

- **Clean install:** create an empty supported PostgreSQL database, run the complete ordered migration set, then run catalog and behavioral acceptance tests.
- **Upgrade:** for every supported release, restore a sanitized copy of the prior supported production schema and data, run the forward migration set, and verify preserved data, constraints, indexes, owners, grants, RLS, and application compatibility.
- **Experimental transition:** `aegis_authority` migrations and test fixtures are not a production baseline. Do not stamp them as applied, rename the schema, copy migration 0015, or infer equivalence. A separate, reviewed data migration would be required if any future deployment has real data in those objects.
- **Failure:** transactional migration failure leaves the migration unapplied and rolls back its DDL. The runner exits nonzero. Operators inspect the exact version and logs; they do not edit the applied history or delete ledger rows to force progress.
- **Forward repair:** once a migration has committed, all corrections are new versioned migrations. A rollback is a separately authored, tested forward migration unless the specific change is provably safe to reverse.
- **Restore:** backup/restore tests verify the ledger and schema agree. A restored database with a ledger/schema mismatch is quarantined from application traffic until reconciled.

CI must exercise an empty-database install, each supported prior-version upgrade fixture, migration concurrency, lock timeout, checksum mismatch, interrupted/failed migration, retry after rollback, and restore consistency.

## 5. Canonical authority DDL requirements

The initial production migration must be authored from the canonical logical design and reviewed as new DDL. It must not be a mechanical copy of the test prototype. At minimum it must:

- Create/validate the `snarg_control` schema owned by `snarg_control_owner`; revoke PUBLIC and unrelated roles.
- Reconcile prototype objects and missing invariants: immutable issuer/subject and principal class; terminal revocation; tenant-aware composite foreign keys; complete tenant/principal/membership/role/permission version invalidation; decision evidence; append-only authority audit; and external audit export contract.
- Define deterministic trigger/function ownership, fixed safe search paths, explicit EXECUTE revokes, exact capability grants, and safe default privileges.
- Ensure role and permission catalogue mutations, membership mutations, audit events, and version increments commit atomically.
- Define lock ordering and the linearization point for authorization concurrent with tenant/principal/membership/role revocation. The next protected transaction must observe a committed revocation.
- Define a least-privilege read-only authorization interface for the broker/API. It accepts only verified identity context bound by the approved assertion/session protocol; no caller-settable GUC, header, query parameter, tenant ID, unverified claim, or model output establishes authority.
- Keep provisioning writes behind a separate authenticated, audited, constrained control-plane interface. No general API or broker table DML.
- Include catalog assertions for owner attributes, schema/table/function ownership, default ACLs, role memberships, effective table/function privileges, SECURITY DEFINER search paths, and PUBLIC access.

The current test prototype is useful behavioral reference but is not production-ready DDL. In particular, its bootstrap role creation is fixture-oriented, it creates a schema directly, and its trigger/function ownership and grants require explicit production reconciliation. Its audit outbox is not proof of an independently administered export destination. These points must be resolved in the migration review rather than copied forward.

## 6. Deployment credential and secret handling

- Use the deployment platform's secret manager or short-lived workload identity to obtain the migrator credential. Never put credentials in Git, CI artifacts, command-line arguments, logs, or checked-in environment files.
- Use separate secrets and pools for runtime API, OIDC broker, workers, provisioning, and audit export where those components are deployed separately.
- Runtime connection configuration uses certificate-verified TLS; production must not weaken verification to make a deployment pass.
- Rotate credentials on a documented schedule and immediately on suspected exposure. Provision/revoke login roles through the bootstrap/deployment control plane, not application code.
- Keep signing keys and OIDC AEAD keys outside PostgreSQL. The database stores neither private keys nor plaintext login transaction secrets.
- Define emergency credential revocation, database failover, connection pool draining, backup access, and break-glass approval before production rollout.

## 7. Required implementation gates

1. Confirm supported PostgreSQL provider/version matrix and whether `snarg_control` resides in a dedicated database or a separately credentialed schema boundary. The prototype currently proves neither production isolation option.
2. Verify SQLx 0.8.6 migrator behavior and implement the deployment-only runner with no startup migration path.
3. Add bootstrap role/ACL preflight and postflight catalog assertions.
4. Author the first canonical `snarg_control` migration as new production DDL, including complete grants and ownership.
5. Add clean-install, upgrade, failure/retry, checksum, lock, restore, and adversarial non-owner integration tests.
6. Obtain independent PostgreSQL/security review of migration SQL and authorization/revocation transaction semantics.
7. Only then implement the read-only tenant identity repository and connect it to the verified OIDC/session path.

## 8. Explicit non-authorization

This document is an implementation design proposal only. It creates no migration files, roles, grants, credentials, tables, or live database changes. It does not authorize production deployment, merge, changes to `main`, or promotion of any experimental `aegis_authority` artifact. PR #249 remains a draft until the user explicitly requests otherwise and the review gates are met.
