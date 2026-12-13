# aegis-control-plane

Initial control-plane service boundary for AEGIS-PQ.

## Current scope

- Validates required PostgreSQL connection configuration.
- Defaults to loopback binding (127.0.0.1:8080); network exposure must be explicit.
- Redacts the database URL from Debug output.
- Defines a readiness predicate requiring valid configuration, database availability, and current migrations.

## Explicit non-goals

This crate does not start an HTTP server, open a database connection, run migrations, authenticate requests, verify OIDC tokens, resolve tenant membership, or authorize application operations. The readiness struct is a contract for a future runtime adapter, not a live health endpoint.

## Configuration

- DATABASE_URL — required; must use postgres:// or postgresql://.
- AEGIS_BIND_ADDR — optional socket address; defaults to 127.0.0.1:8080.
- AEGIS_SERVICE_NAME — optional non-empty service identifier.

Supply secrets through the deployment secret manager. Never commit them or include them in logs.
