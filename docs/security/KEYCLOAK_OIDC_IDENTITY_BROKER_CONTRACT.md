# SNARG-PQ Keycloak OIDC Identity Broker — Implementation Contract

**Status:** implementation contract / acceptance specification. This document does not claim that an OIDC broker is implemented or production-ready.

## Decision

Use **Keycloak as the initial OpenID Connect provider** for human sign-in. Keep the broker provider-facing boundary replaceable so another standards-compliant OIDC issuer can be added without changing tenant authorization semantics.

The broker authenticates an external identity. SNARG-PQ PostgreSQL remains the authoritative source for principals, tenant memberships, role grants, permission scopes, membership versions, and authorization decisions.

## Trust boundaries

1. Keycloak authenticates the human and issues OIDC tokens.
2. The SNARG-PQ broker validates the OIDC response and establishes a local authenticated session.
3. The broker resolves the principal by the exact pair `(issuer, subject)`; `sub` is opaque and must never be treated as an email or username.
4. SNARG-PQ tenant authority resolves the principal's current memberships and status from PostgreSQL.
5. The authorization layer evaluates the requested exact operation scope using current database authority and epoch/version checks.

**Never derive tenant identity or permissions from user-editable request fields, an untrusted tenant header, email domain, Keycloak group/role claims, or model/agent output.** A token's optional tenant/group claims may be retained as non-authoritative audit context only; they must not grant membership or permissions.

## OIDC flow

Initial supported flow: Authorization Code with PKCE (S256) for interactive human users.

- Require HTTPS for issuer, authorization, token, JWKS, and callback endpoints outside local development.
- Register exact redirect URIs; reject wildcard or prefix matching.
- Generate cryptographically random, single-use `state`, `nonce`, and PKCE verifier per login attempt; bind them to the initiating browser session and expire them quickly.
- Validate state before processing the callback; validate nonce against the ID token.
- Exchange the authorization code only at the configured token endpoint using the PKCE verifier and the configured confidential-client authentication method.
- Do not enable implicit or resource-owner-password flows.
- Do not accept access tokens as ID tokens or use an ID token as an API bearer credential.

Client-credentials/service principals are explicitly out of scope for this human-principal adapter. Add them only with a separate identity kind, audience, lifecycle, and authorization review.

## ID token validation requirements

Validate cryptographic signature using keys obtained from the configured issuer's OIDC discovery/JWKS metadata and enforce all of the following:

- Exact configured `iss` match; no issuer chosen from untrusted input.
- `aud` contains the configured client ID; if multiple audiences are present, validate `azp` according to OIDC rules.
- Valid signature under an explicitly configured asymmetric algorithm allowlist; reject `none`, symmetric/HMAC algorithms, algorithm/key-type confusion, and unknown algorithms.
- `exp`, `iat`, and optional `nbf` with a small configured clock-skew allowance and maximum token age.
- Non-empty, bounded `sub`; use exact `(iss, sub)` as the external identity key.
- Required `nonce` matches the one-time login transaction.
- Reject malformed, duplicate, or unsupported critical claims rather than silently weakening validation.

JWKS handling must bound cache lifetime, refresh once on an unknown `kid`, prevent unbounded refresh loops, handle overlapping keys during rotation, and fail closed if no valid signing key can be established. Discovery metadata must be pinned to the configured issuer and HTTPS origin; do not follow arbitrary token-supplied URLs.

## Principal and tenant mapping

- Upsert or resolve `authority_principals` using `identity_kind = 'oidc_human'`, exact `issuer`, and exact `subject`.
- Do not use email as a stable identifier. Email and display name are optional profile attributes, not identity keys.
- A disabled/suspended principal must be rejected even when the OIDC token is valid.
- A valid identity with no active tenant membership is authenticated but has no tenant access.
- Tenant selection must resolve against active memberships in PostgreSQL. If multiple memberships exist, require an explicit selection that is checked server-side against those memberships; never trust the submitted tenant ID alone.
- Every protected operation must re-check current membership/role authority in its transaction. Do not cache positive membership or permission decisions across requests.
- Keycloak realm/client roles and groups do not automatically create SNARG-PQ role grants. Any future provisioning sync must be a separately authorized, audited workflow.

## Local session and token handling

- Prefer a broker-managed opaque session cookie: Secure, HttpOnly, SameSite=Lax or Strict as required by the callback design, narrow Path, bounded lifetime, and server-side revocation.
- Apply CSRF protection to state-changing browser requests; validate Origin/Referer as defense in depth.
- Do not expose refresh tokens to browser JavaScript. Initial release should avoid offline refresh tokens unless the storage, rotation, revocation, and incident-response design is separately approved.
- Never log authorization codes, ID/access/refresh tokens, PKCE verifiers, client secrets, or full callback query strings.
- Store client secrets only in the deployment secret manager; never in source, migration data, or ordinary application configuration files.
- Logout must revoke the local session. Provider logout/token revocation integration is a separate capability and must not be represented as local-session revocation.

## Configuration contract

Required deployment configuration (names are proposed and may be adapted to the existing configuration convention):

- `SNARG_OIDC_ISSUER_URL`: exact Keycloak realm issuer URL.
- `SNARG_OIDC_CLIENT_ID`: registered confidential client identifier.
- `SNARG_OIDC_CLIENT_SECRET_FILE`: path mounted from a secret manager; never a literal secret.
- `SNARG_OIDC_REDIRECT_URI`: exact registered HTTPS callback.
- `SNARG_OIDC_ALLOWED_ID_TOKEN_ALGS`: explicit asymmetric allowlist supported by the chosen OIDC library.
- `SNARG_OIDC_CLOCK_SKEW_SECONDS`: small bounded value.
- `SNARG_SESSION_TTL_SECONDS`: bounded local session lifetime.
- `SNARG_PUBLIC_BASE_URL`: canonical HTTPS origin used for callback and cookie policy.

Production startup must fail closed when required settings are absent, malformed, insecure, or inconsistent. Local development may use an explicitly separate development issuer and callback; production must never silently fall back to development settings.

## Required negative and lifecycle tests

1. Wrong issuer, audience, authorized party, signature, or algorithm is rejected.
2. Expired, not-yet-valid, future-issued, malformed, or over-age token is rejected.
3. Missing, mismatched, replayed, or expired state/nonce is rejected.
4. Missing PKCE, wrong verifier, and code replay are rejected.
5. Unknown `kid` triggers at most one bounded JWKS refresh; unresolved key fails closed.
6. JWKS key rotation accepts valid overlap and rejects retired/unknown keys after the defined overlap.
7. Duplicate or ambiguous external identity mappings are rejected; exact issuer+subject resolves deterministically.
8. Valid OIDC identity with no membership, suspended membership, revoked membership, or disabled principal receives no tenant access.
9. Forged tenant header/body/query parameter and forged group/role claim cannot change tenant membership or permission.
10. Membership revocation and role-grant revocation take effect on the next protected operation; no positive authorization cache masks revocation.
11. Session fixation, CSRF, cookie flag, logout, and session-expiry tests pass.
12. Logs, traces, errors, and audit metadata contain no bearer tokens, codes, secrets, or PKCE verifier.

## Rollout gates

- Pin and review the OIDC/JWT library and supported algorithm set.
- Implement the adapter behind an explicit feature/configuration gate.
- Add a disposable Keycloak integration-test realm with deterministic fixtures; do not use production credentials in CI.
- Test issuer/JWKS outage, key rotation, clock skew, database outage, and session-store outage.
- Obtain security review of callback/session/tenant-selection boundaries.
- Deploy first in a non-production environment with break-glass access and rollback tested.
- Do not enable production login until the negative tests and operational gates pass.

## Explicit non-goals

This milestone does not provision tenants, infer membership from Keycloak roles, implement service-to-service client credentials, create a custom JWT format, or replace PostgreSQL authorization. It does not claim FIPS validation, independent audit, or production readiness.
