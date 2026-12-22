# SNARG-PQ PostgreSQL migrator

This package is a deployment-time executable, deliberately separate from
`snarg-pq-runtime`. The application runtime must never apply schema changes
during startup.

## Current safety gate

There are no approved production migrations embedded in this package yet.
The executable therefore exits before reading credentials or connecting to
PostgreSQL. Do not copy the experimental `aegis_authority` migrations into
this directory. Production DDL must first be approved against the canonical
`snarg_control` authority model.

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

## Required validation before production use

Add PostgreSQL integration tests for clean install, idempotent rerun, checksum
drift, dirty/missing versions, transactional rollback and retry, concurrent
runner contention, lock timeout, cancellation/connection-drop lock release,
ledger/schema-owner privileges, and rejection of an incorrect migration role.
The role/ledger ownership split must be proven in PostgreSQL rather than assumed.

This executable is not production-ready until those tests pass and an approved
canonical migration set exists.
