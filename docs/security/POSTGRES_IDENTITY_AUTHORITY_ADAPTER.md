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

The adapter is native async (`tokio-postgres`) and uses a bounded set of
independently authenticated connections. A per-connection health signal marks
a connection unavailable when its driver future exits. Pool selection skips
unhealthy connections and rechecks health after acquiring a connection lock.
If no healthy connection is available, authorization fails closed. There is no
automatic reconnect or request replay; connection recovery is a separate
operational gate.

## Fail-closed mapping

- SQL/network errors and client-side query deadline expiry map to
  `AuthorityError::Unavailable`.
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

Both authority reads have a five-second client-side deadline, while each
PostgreSQL connection enforces a four-second server-side `statement_timeout`.
The server deadline is intentionally shorter so PostgreSQL should cancel the
statement before the client abandons its future. The live PostgreSQL integration
test runs a deliberately long `pg_sleep`, requires SQLSTATE `query_canceled`,
and then verifies that the same connection can execute another query. This
proves server-side statement cancellation in the tested PostgreSQL 16 setup;
it does not establish cancellation behavior for every query plan, database
provider, proxy, or deployment configuration.

## Remaining production gates

This adapter is not a deployable identity broker. Still required:

1. Runtime tests for unhealthy-slot selection, all-slots-unhealthy behavior,
   pool saturation, connection loss during an in-flight query, cancellation,
   and recovery. Do not automatically retry authorization against stale
   snapshots.
2. Validate the four-second server deadline and cancellation behavior against
   each supported PostgreSQL provider/proxy configuration; the CI test currently
   proves the contract on PostgreSQL 16.
3. Pool metrics, connection lifecycle/soak testing, and bounded recovery
   behavior that never replays an authorization decision implicitly.
4. A deployment-owned secret/KMS integration and credential rotation policy.
5. Tenant membership authorization for administrative lifecycle operations,
   audit actor binding, and request-to-operation mapping in trusted server code.
6. Integration of signed, transaction-bound tenant assertions with the
   existing RLS policies and independent security review.

Passing unit/CI tests does not establish production tenant isolation or
production readiness.
