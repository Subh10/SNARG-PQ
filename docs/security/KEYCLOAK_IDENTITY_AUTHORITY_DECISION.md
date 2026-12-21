# Initial Identity Authority Decision — Keycloak OIDC + SNARG-PQ Membership

Status: approved architecture direction; implementation and security review pending.
Scope: first supported shared-pool SaaS reference deployment. This decision does not make the PostgreSQL tenant-identity prototype production-ready.

## Decision

Use self-hosted Keycloak as the initial human authentication provider through OpenID Connect (OIDC). SNARG-PQ remains the authoritative source for tenant lifecycle, principal-to-tenant membership, role assignment, operation scopes, and authorization decisions.

The responsibilities are intentionally separate:
- **Keycloak authenticates the principal.** It proves control of an account in a configured realm and issues OIDC tokens.
- **SNARG-PQ authorizes tenant access.** It resolves the authenticated immutable principal against its own tenant membership and policy records for each authorization decision.
- **The trusted identity broker bridges the two.** It validates the OIDC token, resolves active SNARG-PQ membership and operation permissions, and only then creates a short-lived database assertion for the transaction-bound PostgreSQL verifier.

A Keycloak realm, group, role, email address, username, requested tenant ID, or token-supplied tenant claim is not by itself proof of SNARG-PQ tenant membership.

## Principal identity and token validation

For human principals, use the pair (issuer, subject) as the immutable external identity key. Do not key identity by email, display name, username, or mutable group name.

The broker must validate signature against keys from the configured issuer's trusted JWKS endpoint; exact allowlisted issuer and expected audience/client; an explicitly allowlisted signing algorithm (reject none and algorithm confusion); exp and nbf with bounded clock skew; required subject and token claims; and nonce/state and authorization-code protections where applicable.

Issuer discovery and JWKS endpoints must be pinned to operator-configured trusted origins. Never follow token-controlled issuer or key URLs. Do not accept arbitrary issuers or dynamically enroll a realm from an untrusted token.

The broker must not forward raw bearer tokens or private signing material to PostgreSQL.

## SNARG-PQ authoritative membership model

The membership authority is a SNARG-PQ-owned relational store, initially PostgreSQL, with explicit records for tenant identity and lifecycle; external principal identity (issuer, subject) and principal lifecycle; tenant membership; role/policy assignment and explicit operation scopes; membership/policy version; and audit events for provisioning, invitation/acceptance, role changes, suspension, revocation, and tenant lifecycle changes.

Required states include active and suspended/revoked for principals and memberships, plus active and suspended/closed for tenants. Authorization is deny-by-default: every referenced tenant, principal, membership, role/policy and operation scope must be valid and active at decision time.

The broker derives the tenant from an active membership record after authenticating the principal. A client-provided tenant identifier is only a requested target; the broker must confirm active membership and permission for the requested operation.

Membership changes increment a version or otherwise invalidate outstanding authorization decisions. Revocation must take effect within a documented bounded propagation interval. The initial implementation must check membership and policy online for every new assertion and keep assertion lifetime short; do not rely on long-lived cached group claims.

## Provisioning and enterprise integration

For the first reference profile, tenant creation and membership provisioning are controlled SNARG-PQ administrative workflows. Keycloak account creation/authentication is separate from SNARG-PQ tenant authorization.

Do not silently map all Keycloak realm users or groups into tenants. Do not auto-provision membership solely because a user authenticated successfully.

SCIM 2.0 provisioning and governed IdP group-to-role mapping may be added later as explicit, audited synchronization adapters. Such adapters must write to the SNARG-PQ membership authority, preserve immutable principal keys, define conflict and deprovisioning behavior, and never make raw group claims a direct database authorization source.

## Workload identities

This initial decision covers human OIDC authentication. Service and agent identities require a separate workload-authentication profile (for example SPIFFE/SPIRE or tightly managed mTLS credentials) with explicit workload subject, tenant membership, and narrow operation scopes. Do not treat a human OIDC token as a generic workload credential.

## Broker and database assertion requirements

The broker must authenticate and validate the OIDC principal; resolve the principal and active membership from the SNARG-PQ authority; check tenant lifecycle, membership state, role/policy, requested operation, and resource constraints; derive assertion claims from trusted configuration and records rather than request fields or model output; fail closed on authentication, membership, policy, signing, or audit dependency outages; sign narrowly scoped short-lived assertions using production keys held outside the application and PostgreSQL trust boundary; bind assertions to backend and transaction challenges; prevent replay; and record auditable decisions without logging bearer tokens or private key material.

The database verifier must independently verify signature and transaction binding. Caller-settable custom GUCs remain untrusted transport/context only and cannot authorize access. The broker must never accept a tenant ID and simply sign it.

## Operational and security gates

Before production use, threat-model Keycloak realms/clients/secrets/redirect URIs/admin access/backups/key rotation/JWKS behavior; define MFA, account recovery, emergency disablement, issuer migration and tenant offboarding; define membership administration, invitation/acceptance, least-privilege roles, role changes, audit retention and break-glass; test invalid issuer/audience/signature/algorithm, expiry, key rotation, duplicate subjects across issuers, suspended principals, revoked memberships, cross-tenant requests, denied scopes and dependency outages; test concurrent revocation; separate KMS/HSM assertion-signing keys from Keycloak token-signing keys; and complete PostgreSQL RLS/privilege conversion, pooler tests, independent security review and operational review.

## Explicit exclusions

This decision does not authorize production rollout, close the tenant identity release blocker, or approve merging PR #179. The current binary assertion format and PostgreSQL parser remain prototype artifacts until encoding, verifier provider, key custody, membership integration, and adversarial tests are independently accepted.

## Decision summary

**Keycloak OIDC authenticates; SNARG-PQ membership and policy authorize; the trusted broker signs; PostgreSQL independently verifies.** No token claim, GUC, request parameter, or model-generated value can replace those boundaries.