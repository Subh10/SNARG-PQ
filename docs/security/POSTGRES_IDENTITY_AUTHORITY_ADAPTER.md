# PostgreSQL Identity Authority Adapter

This module is the first concrete database adapter for the broker authorization
boundary. It calls only the two narrow SECURITY DEFINER functions introduced by
PostgreSQL migration 0015:

- `snarg_identity.resolve_federated_principal(text, text)`
- `snarg_identity.get_authorization_snapshot(uuid, uuid)`

It does not query identity tables directly, read a caller-controlled tenant
setting, or infer membership from OIDC claims.

## Connection and database privileges

`PostgresIdentityAuthority::connect` creates a one-connection pool;
`connect_pool` creates a bounded pool (1–32) of independently authenticated
connections. Each connection establishes PostgreSQL TLS with peer certificate
and hostname verification through OpenSSL, then explicitly assumes the
`snarg_identity_broker` capability role. The system trust store is used by
default; deployments with a private CA must install/configure the appropriate
trust roots. The caller-supplied `tokio_postgres::Config` must identify a
dedicated broker LOGIN that is a member of `snarg_identity_broker`.

Do not use a superuser, schema/table owner, migration account, or role with
`BYPASSRLS`. Migration 0015 intentionally does not create a LOGIN or grant
membership automatically. Deployment automation must provision the broker
credential and grant the minimum required role membership. The adapter
requires only schema USAGE and EXECUTE on the two read functions.

## Fail-closed mapping

- SQL/network errors map to `AuthorityError::Unavailable`.
- Invalid JSON shape, unknown state values, invalid timestamps, zero membership
  versions, or tenant/principal response mismatches map to
  `AuthorityError::InvalidResponse`.
- A well-formed `found: false` response maps to `Ok(None)`, which the broker
  denies.
- OIDC issuer/subject resolution returns the immutable principal ID and
  credential class; membership/roles are read separately for the requested
  tenant.
- Fractional PostgreSQL timestamps are rounded conservatively to whole
  seconds: `valid_from` rounds up and `valid_until` rounds down. This can
  deny a sub-second boundary interval, but cannot grant earlier than the
  configured start or later than the expiry.

## Remaining production gates

The adapter uses the synchronous postgres client. Do not call its blocking
methods directly on an async executor thread; place authorization calls on a
dedicated blocking worker pool or replace this adapter with an async pool before
high-concurrency deployment.

This adapter is not a deployable identity broker. Still required:

1. Runtime integration tests against PostgreSQL 16 using the actual restricted
   broker LOGIN and migration 0015 grants (including denial for direct table
   access and execution of ungranted functions).
2. Pool lifecycle, connection loss, statement timeout, retry and concurrency
   tests. Do not automatically retry authorization against stale snapshots.
3. A deployment-owned secret/KMS integration and credential rotation policy.
4. Tenant membership authorization for administrative lifecycle operations,
   audit actor binding, and request-to-operation mapping in trusted server code.
5. Integration of signed, transaction-bound tenant assertions with the
   existing RLS policies and independent security review.

Passing unit/CI tests does not establish production tenant isolation or
production readiness.
