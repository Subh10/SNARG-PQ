# aegis-control-plane

Initial control-plane configuration and PostgreSQL runtime boundary for AEGIS-PQ.

## Current scope

- Validates PostgreSQL URL, service name, bind address and bounded pool settings.
- Defaults to loopback binding (127.0.0.1:8080); network exposure must be explicit.
- Redacts the database URL from Debug output.
- Opens a bounded SQLx PostgreSQL pool and performs a `SELECT 1` connectivity check.
- Verifies presence of the eight relations introduced by control-plane migration 0011.

## Configuration

- `DATABASE_URL` — required; must use `postgres://` or `postgresql://`.
- `AEGIS_BIND_ADDR` — optional socket address; defaults to `127.0.0.1:8080`.
- `AEGIS_SERVICE_NAME` — optional non-empty service identifier.
- `AEGIS_DB_MAX_CONNECTIONS` — optional integer from 1 to 100; defaults to 10.
- `AEGIS_DB_ACQUIRE_TIMEOUT_SECS` — optional integer from 1 to 120; defaults to 5.

Supply secrets through the deployment secret manager. Never commit them or include them in logs.

## Schema readiness semantics

`verify_control_plane_schema` checks that the expected relations exist. It does not prove that their columns, constraints, indexes, row-level security policies, triggers, or migration contents match a particular version. It is not a migration-version ledger and does not apply migrations. Deployments must run the reviewed migration set separately and verify it with migration-specific contract tests.

## Explicit non-goals

This crate does not start an HTTP server, authenticate requests, verify OIDC tokens, resolve tenant membership, set tenant RLS context, evaluate application permissions, provision tenants, or authorize operations. It does not expose a live health endpoint. The caller must ensure runtime connections use a least-privilege non-owner role without `BYPASSRLS`; this crate does not enforce database role grants.


## Tenant session boundary (PR #126)

The `tenant_session` module establishes a transaction-scoped tenant session only when an in-crate authentication adapter supplies a `VerifiedOidcIdentity`. Its constructor is crate-private: untrusted request fields or an unverified bearer token must never be used to create one. The module itself does not validate JWT signatures or OIDC claims; an authentication adapter must validate signature, issuer, audience, expiry and nonce before constructing the identity.

For a requested tenant, the module sets `aegis.tenant_id` with transaction-local `set_config(..., true)` and then requires an active membership for the exact issuer/subject in an active tenant. The tenant ID is only a selector, not authorization proof. On failure no session is returned. Keep all tenant-scoped SQL in the returned transaction; the RLS setting is cleared at transaction end. This is a membership/session boundary, not a role/permission evaluator, HTTP middleware, token verifier, or tenant provisioning flow.
