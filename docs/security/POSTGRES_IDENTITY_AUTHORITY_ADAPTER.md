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

Every pooled database session applies PostgreSQL's server-side
`statement_timeout = 4500ms` after assuming the broker capability role. The
adapter's five-second client deadline is deliberately longer, leaving the
server time to cancel an overlong statement and return the database error
before the client abandons its query future. This is a per-session setting;
database/role defaults and connection-pooler behavior must be validated in
deployment. The server setting bounds statement execution, not time spent
waiting to acquire an application pool slot or establish a connection.

The live PostgreSQL integration test deliberately exceeds the 4.5-second
server deadline, observes SQLSTATE `57014` (query canceled), and proves the
same restricted broker connection can execute a subsequent query. This
validates server-side cancellation and connection usability in the CI
PostgreSQL environment; deployment-specific pooler and production load
behavior still require validation. A client timeout alone must never be
presented as proof of server cancellation.

## Remaining production gates

This adapter is not a deployable identity broker. Still required:

1. Runtime tests for unhealthy-slot selection, all-slots-unhealthy behavior,
   bounded pool-acquisition timeout under saturation, connection loss during an in-flight query, cancellation,
   and recovery. Do not automatically retry authorization against stale
   snapshots.
2. Live PostgreSQL proof that `statement_timeout` cancels an overlong broker
   query, returns SQLSTATE `57014`, and leaves the connection usable for a
   subsequent authorized read.
3. Pool metrics, connection lifecycle/soak testing, and bounded recovery
   behavior that never replays an authorization decision implicitly.
4. A deployment-owned secret/KMS integration and credential rotation policy.
5. Tenant membership authorization for administrative lifecycle operations,
   audit actor binding, and request-to-operation mapping in trusted server code.
6. Integration of signed, transaction-bound tenant assertions with the
   existing RLS policies and independent security review.

Passing unit/CI tests does not establish production tenant isolation or
production readiness.
