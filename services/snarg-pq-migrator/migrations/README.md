# SNARG-PQ PostgreSQL migrator

This package is a deployment-time executable, deliberately separate from
`snarg-pq-runtime`. The application runtime must never apply schema changes
during startup.

## Current implementation slice

The first candidate production migration creates the dedicated
`snarg_identity` schema and the immutable trust-anchor scope/revision
registry. It is owned by `snarg_identity_owner`, uses the existing
bootstrap-provisioned roles, and grants no privileges to runtime identities.
The migration is under review and is not authorized for production execution.

This is deliberately a narrow identity-owned slice. It does not yet create
the transaction-scoped challenge API, trusted signature-verification API,
verified-binding handoff, or runtime grants. The existing fixture migrations
remain test-only and are not embedded in this production migrator.

The executable now embeds exactly this one candidate migration. Do not run
it against a production database until the migration and its PG16/17
restricted-role acceptance tests have been reviewed and explicitly approved.

## Configuration

Once approved migrations are added:

- `SNARG_PQ_MIGRATOR_DATABASE_URL` is required and must identify the dedicated
  deployment migration identity. TLS certificate verification is mandatory
  (`verify-full`).
- `SNARG_PQ_MIGRATOR_STATEMENT_TIMEOUT_MS` defaults to 30000.
- `SNARG_PQ_MIGRATOR_OVERALL_TIMEOUT_SECS` defaults to 900.

The runner uses one PostgreSQL connection for the full SQLx migrator lifecycle,
so SQLx's session-level advisory lock remains attached to that connection.
A connection-local `statement_timeout` bounds blocking advisory-lock acquisition;
the overall Tokio deadline bounds the complete run. On deadline cancellation,
the connection is dropped, releasing its session-level lock.

SQLx's built-in migration ledger and checksum validation are retained. The
runner must not enable ignore-missing migrations or use no-transaction
migrations in the initial production baseline. Deployment artifact digest,
runner identity, deployment ID, target environment, and resulting migration
version belong in a separate deployment attestation—not custom ledger columns.

## Protected identity-owner prerequisite

The deployment bootstrap contract includes a dedicated
`snarg_identity_owner` role in addition to `snarg_control_owner` and
`snarg_migration_ledger_owner`.

- `snarg_identity_owner` must be NOLOGIN, NOINHERIT, non-superuser, and have
  no database/role creation, replication, or BYPASSRLS attributes.
- The deployment migrator `snarg_control_migrator` must receive an explicit
  SET-only membership in both `snarg_control_owner` and
  `snarg_identity_owner` (`INHERIT FALSE, SET TRUE, ADMIN FALSE`).
- Runtime roles must not be members of either owner role, the migrator, or
  the ledger owner.
- The migrator preflight validates these memberships and fails closed; it
  does not create roles, grant memberships, or repair an unsafe deployment.
- The privileged provider installation remains a separate bootstrap stage.
  The ordinary SQLx migrator must not install or upgrade the superuser-only
  PostgreSQL extension.

This is a prerequisite contract, not evidence that the production identity
schema, trust-anchor registry, challenge store, verified-binding table, or
SECURITY DEFINER verifier has been deployed.

## Required validation before production use

Add PostgreSQL integration tests for clean install, idempotent rerun, checksum
drift, dirty/missing versions, transactional rollback and retry, concurrent
runner contention, lock timeout, cancellation/connection-drop lock release,
ledger/schema-owner privileges, and rejection of an incorrect migration role.
The role/ledger ownership split must be proven in PostgreSQL rather than assumed.

This executable is not production-ready until those tests pass and an approved
canonical migration set exists.

### Bootstrap prerequisite for the first identity schema

The first migration executes `SET LOCAL ROLE snarg_identity_owner` before
creating the schema. PostgreSQL requires the effective role to have
`CREATE` on the current database for `CREATE SCHEMA`. The bootstrap
operator must therefore grant that privilege temporarily to
`snarg_identity_owner` for the initial schema-creation migration, then
revoke it immediately after successful creation. Do not leave database-level
`CREATE` on the identity owner or any runtime role. The PG16/17 integration
test models this temporary grant and verifies it is removed. Subsequent
migrations do not need the database-level grant once the schema exists.
