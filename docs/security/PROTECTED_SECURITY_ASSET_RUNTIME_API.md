# Protected security asset HTTP API

**Status:** candidate implementation; deployment grants and external identity-provider configuration remain gated.

## Routes

- `POST /v1/security-assets` creates a tenant-scoped security asset.
- `GET /v1/security-assets/{asset_id}?correlation_id=<uuid>` reads one asset.

Both routes require an OIDC bearer token. They do not accept tenant ID, subject ID, or actor type from request headers or JSON. Those values are derived from the validated signed token. The trusted identity issuer must include a canonical decimal-string `membership_version` claim reflecting the current SNARG-PQ membership episode.

## Request identity and transaction flow

For each request the runtime:

1. Fetches the configured OIDC JWKS over HTTPS and validates the bearer token signature, issuer, audience, and expiry. Symmetric HMAC algorithms are rejected; the signing key is selected by `kid`.
2. Begins one PostgreSQL transaction and keeps it on one pinned SQLx connection.
3. Issues the database-bound Tenant Assertion challenge using independently established OIDC claims and the route's fixed operation scope.
4. Constructs the Tenant Assertion v1 payload, binds the database-issued nonce, backend PID, top-level xid8, and timestamps, then signs the exact domain-prefixed payload through OpenBao Transit.
5. Requires the returned OpenBao signature key version to equal the configured version and verifies/consumes the assertion through the existing protected PostgreSQL verifier on the same transaction.
6. Calls the protected `snarg_app` API. The database rechecks current membership and permission, derives tenant and actor from the verifier-owned binding, and performs the asset operation in that same transaction.
7. Commits the decision and any audit/outbox evidence. Denials are committed so their audit record is retained; failures roll back.

The runtime never accepts a caller-selected tenant or subject, never reacquires a connection, and never commits between challenge issuance, assertion verification, authorization, and protected work.

## Required environment

In addition to `SNARG_PQ_DATABASE_URL` and `SNARG_PQ_BIND_ADDR`:

- `SNARG_PQ_OIDC_ISSUER`: exact expected OIDC issuer.
- `SNARG_PQ_OIDC_AUDIENCE`: API audience required in the signed token.
- `SNARG_PQ_OIDC_JWKS_URL`: HTTPS JWKS endpoint.
- `SNARG_PQ_ASSERTION_AUDIENCE`: Tenant Assertion v1 audience registered in the trust-anchor registry.
- `SNARG_PQ_ASSERTION_KEY_ID`: distinct trust-anchor key ID corresponding to the configured Transit key version.
- `SNARG_PQ_ASSERTION_KEY_VERSION`: expected OpenBao Transit signature version; rotate using a new key ID during overlap.
- `SNARG_PQ_OPENBAO_ADDR`: HTTPS OpenBao address.
- `SNARG_PQ_OPENBAO_TOKEN`: runtime-scoped token with sign permission only on the assertion Transit key.
- `SNARG_PQ_OPENBAO_TRANSIT_KEY`: Ed25519 Transit key name.

The OIDC issuer must be the trusted SNARG identity authority, not an arbitrary end-user-selected issuer. Its `tenant_id`, `actor_type`, and `membership_version` claims must be issued from its authenticated identity and membership state. If membership-version freshness cannot be guaranteed, do not issue the token; stale versions are denied by the database authority API.

The OpenBao Transit public key for the selected version must be registered in `snarg_identity` under the configured key ID, issuer, and assertion audience. Keep private signing material in OpenBao. For overlap, register old and new public keys under distinct key IDs; do not reuse one key ID for ambiguous active versions.

## Deployment boundary

Migration 0010 intentionally grants no runtime table access or function execution. A separate, reviewed grant for the exact protected API functions and verifier/challenge functions is required before the HTTP routes can operate against a provisioned database. No production grant, OIDC issuer, OpenBao key, credential, migration execution, or deployment is created by this code change.

The JWKS document is fetched per request in this candidate implementation. Add a bounded, rotation-aware cache and rate controls before production. Provider-backed PostgreSQL 16/17 end-to-end acceptance, cross-tenant denial, replay, stale membership version, revocation race, rollback, and injected audit/outbox failure tests remain required.
