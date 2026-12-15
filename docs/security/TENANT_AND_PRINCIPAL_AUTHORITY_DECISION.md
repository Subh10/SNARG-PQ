# SNARG-PQ Tenant and Principal Authority — Architecture Decision

**Status:** approved architecture baseline; implementation is not yet production-ready.
**Tracking:** issue #177; identity prototype PR #179.

## Decision

SNARG-PQ owns canonical tenant, principal, membership, and authorization-policy records. External identity systems authenticate principals and provide federation signals; they do not define SNARG-PQ tenant membership. The first deployment profile supports OIDC federation for human identities and SPIFFE/SPIRE or an equivalent workload-identity system for services and agents.

The identity broker is the only service allowed to convert an authenticated principal, active tenant membership, and authorized operation into a signed PostgreSQL transaction identity assertion.

## Authority boundaries

1. **Tenant authority:** the SNARG-PQ control plane provisions and suspends tenants. Tenant IDs are immutable opaque UUIDs. Lifecycle states are provisioning, active, suspended, and closed. Closed tenants remain audit tombstones and cannot be reactivated; a new tenant gets a new ID.
2. **Principal authority:** federated human principals are keyed by the immutable issuer-and-subject pair. Service and worker principals are keyed by normalized immutable workload identity URIs. Email, display names, usernames, and client-provided IDs are attributes, never identity keys.
3. **Federation:** OIDC validates human authentication; workload identity validates service/worker credentials. Adapters map verified external identities to pre-provisioned SNARG-PQ principals. Just-in-time account creation is disabled by default.
4. **Membership authority:** SNARG-PQ owns membership, role assignments, scopes, suspension, expiry, and revocation. IdP groups may be mapped through explicit audited synchronization policy, but group claims alone never establish membership.
5. **Authorization:** the broker checks tenant state, principal state, membership state and validity, actor class, and requested operation/scope against server-side policy. Deny by default. A client-supplied tenant is only a requested tenant selector.
6. **Database trust:** PostgreSQL accepts only broker-signed assertions verified against protected public trust anchors and bound to the live backend and top-level transaction. The broker signing key is held by KMS/HSM, never exposed to the application or database.
7. **Audit:** tenant provisioning, principal linking, membership/role/scope changes, federation mapping changes, broker decisions, key lifecycle, and emergency actions produce append-only correlated audit records.

## Lifecycle and operations

- Tenant provisioning is a privileged, idempotent, audited control-plane operation.
- Principal linking requires verified federation identity and an explicit enrollment policy. One issuer/subject identity cannot be linked to multiple principals.
- Membership changes require an authorized tenant administrator or approved enterprise provisioning workflow. Record actor, reason, source, effective time, and correlation ID.
- Membership/principal suspension or revocation denies new assertions after the authority transaction commits. Existing transactions are bounded by short assertion lifetime and transaction deadlines; emergency procedures must fence active sessions where required.
- SCIM is a provisioning adapter, not a source of truth. Inbound operations are authenticated, tenant-bound, idempotent, validated, and audited before changing SNARG-PQ records.
- IdP, membership-store, policy-engine, KMS/HSM, clock, or audit dependency failure causes broker issuance to fail closed. High-risk operations require online authority checks.
- Break-glass support is a separate strongly authenticated, time-limited, dual-controlled and audited workflow, never a wildcard role or RLS bypass.

## Federated principal resolution boundary

The PostgreSQL lifecycle migration exposes a restricted `resolve_federated_principal(issuer, subject)` function to the lifecycle capability role. It returns only the immutable identity ID, principal ID, credential class, federated-identity state, and principal state; an unknown or malformed tuple returns `found=false`. PUBLIC has no EXECUTE grant, and the function runs as the restricted schema owner.

This lookup is strictly downstream of credential verification. The broker must first validate the OIDC token or workload-identity credential against configured trust material (issuer, signature algorithm/key, audience, time claims, token type and workload trust domain). Only then may it use the verified issuer+subject tuple for principal resolution. The lookup does not authenticate the caller, prove tenant membership, authorize an operation, or issue a database assertion. Suspended/revoked identity or principal states must be denied by the broker. The database function must never be exposed as an unauthenticated public endpoint.

## Federation verifier implementation boundary

The identity crate now defines post-cryptographic claim-validation contracts for OIDC and SPIFFE identifiers. OIDC claim checks cover exact issuer, audience, authorized-party handling for multiple audiences, subject presence, expiry, not-before, issued-at age, clock skew, and nonce. SPIFFE identifier checks cover exact trust domain, URI shape, traversal/query rejection, and an explicit workload-ID allowlist.

These functions are not cryptographic verifiers. Before invoking OIDC claim validation, a production adapter must validate the compact JWT signature using a strict algorithm allowlist and issuer-bound JWKS, including safe key rotation and cache behavior. Before invoking SPIFFE ID validation, a production adapter must validate the X.509 SVID chain, URI SAN, validity, trust bundle and rotation/revocation semantics. TLS peer authentication and credential-to-principal mapping must remain server-side. No network key discovery, JWT signature validation, X.509 chain validation, SPIFFE Workload API client, or live IdP integration is implemented by the current contract module.

## Authorization model

The initial model is RBAC with explicit operation scopes and resource constraints. Role names map to versioned SNARG-PQ policy bundles; they are not SQL privileges. The broker authorizes a normalized operation tuple (service, resource type, operation, side-effect class) against active membership roles and policy version. Tenant custom policy may narrow permissions but cannot widen mandatory platform safety constraints.

Initial versioned policy bundles must include tenant owner, tenant administrator, security administrator, operator, auditor, and read-only roles. No role receives cross-tenant authority.

## Data and retention

- Tenant and principal IDs are UUIDs generated by trusted control-plane code.
- Federated identity uniqueness is enforced by identity kind, issuer, and subject; workload identities are bound to their trust domain.
- Membership carries a monotonic version and effective validity interval. Revocation is a lifecycle transition, not destructive deletion.
- Audit data is append-only to runtime roles and retained under documented customer policy with legal-hold support.
- Tenant closure is a controlled data-retention workflow, not cascading deletion of identity or audit evidence.

## Implementation sequence

1. Land this authority model and reference relational schema; validate uniqueness, lifecycle constraints, and least-privilege ownership.
2. Implement tenant/principal/membership repositories and transactional lifecycle services with concurrency and idempotency tests.
3. Implement OIDC and workload-identity adapters, including issuer/audience/algorithm/key-rotation validation.
4. Implement versioned RBAC/scope evaluation and authoritative membership checks.
5. Implement broker API and KMS/HSM signing adapter; publish deterministic assertion encoding and shared vectors.
6. Integrate broker with the transaction-bound PostgreSQL verifier.
7. Convert all existing RLS and SECURITY DEFINER paths and six identified PgPool repositories as one reviewed integration.
8. Run adversarial multi-tenant, pooler, revocation-race, failover, backup/restore, and independent PostgreSQL review gates.

## Explicit constraints

This decision does not claim an existing production IdP, membership service, SCIM endpoint, KMS/HSM integration, broker, or production tenant isolation. It does not authorize mass migration edits. The schema reference is not an executable numbered migration until owner/grant model, migration ordering, provider support, and integration tests are agreed.