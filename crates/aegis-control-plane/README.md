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

## JWKS lifecycle management (PR #129)

The `jwks::JwksManager` fetches a JWKS document from one operator-configured HTTPS URL using a rustls-backed HTTP client. Redirects are disabled; URLs containing credentials or fragments and non-HTTPS URLs are rejected. Configure the endpoint as trusted deployment configuration, never from token claims or user input. The manager applies a bounded response size, request timeout and cache lifetime.

A successful refresh replaces the cached snapshot atomically. During key rotation, publish overlapping old and new public keys at the issuer so tokens signed by either key remain verifiable during the overlap. An unknown `kid` triggers one forced refresh and one verification retry. If refresh fails, an existing unexpired snapshot may continue to be used for known keys; an expired or absent snapshot fails closed. Unknown keys remain rejected.

This is a JWKS retrieval/cache component, not OIDC discovery, authorization-code flow, nonce storage, HTTP middleware, login/session management, or role/action authorization. The configured URL's DNS/network destination and egress policy remain deployment responsibilities; use an allowlisted issuer endpoint and restrict outbound network access.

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


## SaaS application inventory (PR #131)

Migration `0012_saas_application_inventory.sql` adds tenant-scoped connector installation and discovered-application tables. Both tables use forced row-level security tied to the transaction-local `aegis.tenant_id` setting. Application identity is namespaced by tenant, connector installation and external ID; an external ID from one connector cannot silently collide with another connector's record.

The `saas_inventory` module provides tenant-session-bound upsert and bounded listing operations for normalized application observations. Source metadata must be a JSON object. Connector credentials and secret values do not belong in inventory metadata; deployments should retain only secret-manager references outside this schema.

This increment is an inventory persistence foundation, not autonomous SaaS discovery or a completed connector. It does not install connectors, authenticate to SaaS vendors, schedule sync jobs, resolve duplicate identities, collect usage/license facts, or provide an HTTP API/UI. The trusted ingestion service must validate connector provenance and sanitize metadata before calling the module. Apply migration 0012 after migration 0011 before using these functions.

## Security event and evidence persistence (PR #134)

Migration `0013_tenant_isolated_security_event_store.sql` adds tenant-scoped normalized security event and evidence-reference tables. Both enforce forced row-level security; evidence references use a composite tenant/event foreign key. Database triggers reject ordinary UPDATE and DELETE operations on both record types.

The `security_event_store` module inserts validated event and evidence contracts only inside an existing verified `TenantSession`, and rejects a payload tenant that differs from the session tenant. Duplicate source event identities are rejected rather than overwritten. Apply migrations 0011, 0012 and 0013 in order.

This is relational metadata persistence, not raw evidence storage, WORM retention, source authentication, connector ingestion, or a tamper-proof audit system. Database owners/superusers can alter triggers and privileges; stronger evidentiary guarantees require independently controlled immutable storage and external audit anchoring.
