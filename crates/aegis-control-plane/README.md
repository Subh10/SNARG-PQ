# aegis-control-plane

Initial control-plane configuration, PostgreSQL runtime, OIDC verification and tenant-session boundaries for AEGIS-PQ.

## Current scope

- Validates PostgreSQL URL, service name, bind address and bounded pool settings.
- Defaults to loopback binding (127.0.0.1:8080); network exposure must be explicit.
- Redacts the database URL from Debug output.
- Opens a bounded SQLx PostgreSQL pool and performs a SELECT 1 connectivity check.
- Verifies presence of the eight relations introduced by control-plane migration 0011.
- Verifies OIDC ID-token signatures and registered claims against an operator-supplied JWKS snapshot.
- Establishes a transaction-scoped tenant session only from an internally verified OIDC identity.

## Configuration

- DATABASE_URL — required; must use postgres:// or postgresql://.
- AEGIS_BIND_ADDR — optional socket address; defaults to 127.0.0.1:8080.
- AEGIS_SERVICE_NAME — optional non-empty service identifier.
- AEGIS_DB_MAX_CONNECTIONS — optional integer from 1 to 100; defaults to 10.
- AEGIS_DB_ACQUIRE_TIMEOUT_SECS — optional integer from 1 to 120; defaults to 5.

Supply secrets through the deployment secret manager. Never commit them or include them in logs.

## OIDC ID-token verification (PR #127)

The oidc::OidcVerifier is configured with one exact issuer, one client audience and a JWKS JSON document. It accepts only RS256 and ES256, requires a key ID, resolves that key from the supplied JWKS, and validates the JWT signature, issuer, audience and expiration before checking a non-empty subject and exact nonce match. Only then does it construct the crate-private VerifiedOidcIdentity used by the tenant-session boundary.

The deployment layer must obtain JWKS only from the issuer's trusted HTTPS JWKS endpoint and refresh the verifier when keys rotate. This crate intentionally does not perform OIDC discovery or outbound network access. The caller must generate a high-entropy nonce for each authentication attempt, bind it to the initiating browser/device session, and atomically consume it after successful verification. A nonce must never be reused. The caller must also validate the OIDC authorization response/state and PKCE flow; ID-token verification alone does not implement the complete authorization-code flow.

This adapter verifies ID tokens only. It is not HTTP middleware, does not extract bearer tokens from requests, does not manage login sessions/cookies, and does not implement role/permission evaluation or per-action authorization.

## Tenant session boundary (PR #126)

For a requested tenant, tenant_session sets aegis.tenant_id with transaction-local set_config(..., true) and then requires an active membership for the exact issuer/subject in an active tenant. The tenant ID is only a selector, not authorization proof. On failure no session is returned. Keep all tenant-scoped SQL in the returned transaction; the RLS setting is cleared at transaction end. This is a membership/session boundary, not a role/permission evaluator or tenant provisioning flow.

## Schema readiness semantics

verify_control_plane_schema checks that the expected relations exist. It does not prove that their columns, constraints, indexes, row-level security policies, triggers, or migration contents match a particular version. It is not a migration-version ledger and does not apply migrations. Deployments must run the reviewed migration set separately and verify it with migration-specific contract tests.

## Operational security requirements

- Keep database credentials in a deployment secret manager.
- Runtime database credentials must be least-privilege, non-owner and must not have BYPASSRLS.
- Keep tenant-scoped queries inside the transaction returned by begin_tenant_session.
- Do not log raw bearer tokens, ID tokens, nonce values or database URLs.
- Refresh JWKS from the configured issuer over authenticated HTTPS and deploy a verifier snapshot with controlled key rotation.
- Apply rate limits and login-abuse controls at the HTTP ingress layer.

## Explicit non-goals

This crate does not start an HTTP server, implement OIDC discovery or authorization-code exchange, validate browser state/PKCE, manage cookies or sessions, provision tenants, evaluate application roles/permissions, or authorize individual operations. It does not expose a live health endpoint. Schema-presence checks do not replace migration-specific validation.
