# SNARG-PQ Tenant Authority — First Deployment Profile

**Status:** approved design decision; implementation pending.
**Parent evidence:** trusted-identity design and transaction-bound PostgreSQL verifier prototype.
**Branch:** `security/tenant-authority-contract`
**Scope:** define the first authoritative tenant and membership model before production schema or broker implementation.

## 1. Decision

SNARG-PQ will own the authoritative tenant, principal, membership, role, and operation-permission records for its first production deployment profile.

Tenant and membership provisioning is administrator-controlled and audited. OIDC and workload identity systems authenticate actors; they do not independently grant tenant membership merely because a token contains a tenant/group claim.

The first profile will not depend on a single external SaaS identity provider as the authorization authority. This preserves shared SaaS, customer-managed, private-cloud, and sovereign deployment options.

## 2. Authentication versus authorization

- **Human authentication:** OIDC. Validate issuer, audience, signature, allowed algorithm, key ID, expiry, not-before, nonce and applicable authentication-time policy. The immutable human principal key is the exact issuer + subject pair; email and display name are attributes only.
- **Workload authentication:** SPIFFE/SPIRE where available, otherwise an explicitly configured mutually authenticated workload credential with rotation and revocation. The immutable workload principal key is its authenticated workload identity URI or credential identity, not a caller-supplied tenant field.
- **Tenant authorization:** SNARG-PQ's protected authority records decide whether the authenticated principal is active, belongs to the requested active tenant, and has the requested operation permission.
- **Database authorization:** the broker signs only the result of those checks. PostgreSQL verifies the signed assertion and binds it to the current backend and top-level transaction. Caller-settable GUCs remain untrusted input and never authorize access.

## 3. Initial provisioning lifecycle

The first deployment profile uses a privileged control-plane administrator workflow to:

1. Create a tenant with a stable immutable tenant identifier and explicit lifecycle state.
2. Register a principal using its immutable authenticated issuer/subject or workload identity.
3. Create an explicit tenant membership linking that principal to the tenant.
4. Assign one or more named roles and operation scopes from a versioned permission catalogue.
5. Record the administrator, reason, timestamp, change identifier, and before/after state in an append-only security audit trail.
6. Activate access only after all records and required audit writes commit atomically.

No public self-service endpoint may create memberships or grant roles in this initial profile. Tenant IDs supplied in API requests select the tenant being requested; they do not establish membership.

Membership changes, role changes, tenant suspension, principal suspension, and revocation must be effective for new broker assertions according to a documented bounded propagation policy. High-risk revocations must support an emergency deny path. Existing database transactions must have a short maximum lifetime and must not outlive the documented revocation bound without explicit policy.

## 4. Required authority model

The logical model must represent, at minimum:

- **Tenant:** immutable ID, status (provisioning/active/suspended/closed), creation metadata and lifecycle audit.
- **Principal:** immutable principal ID, principal kind (human/service/worker), immutable external identity key, status (active/suspended/revoked), creation metadata.
- **Membership:** tenant ID + principal ID, status, validity interval, version, provisioning source and audit metadata.
- **Role:** versioned role identifier and descriptive metadata.
- **Permission:** stable operation/resource/action identifier from a controlled catalogue.
- **Membership role assignment:** tenant-scoped membership, role, validity interval and audit metadata.
- **Role permission assignment:** versioned role-to-permission mapping.
- **Authorization decision audit:** decision ID, tenant, principal, actor kind, requested operation, policy/membership versions, outcome, reason code and timestamp; never store bearer tokens, private keys or unnecessary sensitive claims.
- **Provisioning audit:** administrator identity, change ID, reason, action, before/after references and timestamp.

Database constraints must prevent cross-tenant role assignment, duplicate active identity mappings, invalid lifecycle transitions, and orphaned membership/role records. Use composite tenant-scoped foreign keys where appropriate. Stable IDs must not be recycled.

## 5. Provisioning integrations — later, not authority

SCIM 2.0 provisioning and OIDC group/claim mapping may be added as controlled provisioning adapters. They must translate verified upstream events into audited changes to SNARG-PQ authority records. They must not bypass tenant lifecycle rules, role ceilings, approval requirements, or audit.

Group claims are mapping inputs, not direct database permissions. Mapping changes must be versioned and auditable. Conflicting or stale upstream state must fail closed for new grants; deprovisioning and emergency revocation must have explicit priority semantics.

## 6. Broker contract

The broker must:

1. Authenticate the caller using the configured human or workload adapter.
2. Resolve the immutable principal from verified credential material, never request-supplied subject or actor-type fields.
3. Resolve the requested tenant against the authority store.
4. Check tenant and principal lifecycle, active membership, role assignments, requested operation permission, validity windows, and any required policy constraints.
5. Create an auditable authorization decision.
6. Obtain a one-time database challenge on the same explicit PostgreSQL transaction/backend.
7. Sign a versioned, deterministic assertion containing only the verified principal, tenant, actor kind, issuer, audience, permitted scope, issue/expiry times, key ID, challenge nonce, backend/transaction binding, and decision/version identifiers.
8. Return the assertion only if signing and required audit operations succeed.

The broker must not expose a generic arbitrary-claims signing endpoint. Signing keys remain outside PostgreSQL in a customer-controlled KMS/HSM or an approved self-hosted signing service. Key rotation, revocation, emergency disable, and bounded propagation are mandatory.

## 7. Fail-closed and availability semantics

- Unknown, suspended, closed, expired, or revoked tenants/principals/memberships deny new assertions.
- Missing membership or insufficient operation permission denies the request.
- Authority-store, authentication-provider, policy, signing-service, clock, audit, or verifier failures deny new assertions.
- No cached authorization may extend beyond its explicit short TTL or revocation bound. Cache invalidation and emergency deny behavior must be tested.
- A previously verified transaction binding cannot authorize a later transaction or another pool borrower.
- Break-glass support, if introduced, must be a separate strongly authenticated, time-bounded, approval-controlled and fully audited path. It is not part of the initial implementation.

## 8. Schema and implementation gates

Do not yet convert the existing PostgreSQL migrations or six tenant-GUC repository paths. Before that conversion:

1. Review and approve the concrete schema, constraints, indexes, lifecycle state machine and permission catalogue.
2. Implement administrator-only provisioning APIs and atomic audit writes.
3. Implement OIDC and workload authentication adapters with issuer/key rotation and negative tests.
4. Implement membership/operation authorization and revocation propagation tests.
5. Select and validate deterministic assertion encoding with shared Rust/broker/PostgreSQL test vectors.
6. Select supported PostgreSQL verifier implementations per deployment profile; pgsodium remains a prototype candidate only.
7. Complete the broker-to-database transaction protocol and adversarial pool/replay/cancellation tests.
8. Convert all affected RLS policies, SECURITY DEFINER routines and repository paths as one reviewed security change.
9. Perform live-database role/ACL/owner/RLS attestation and independent PostgreSQL security review.

## 9. Explicit non-claims

This document records an approved architecture decision. It is not an implemented tenant authority, production identity broker, completed migration, security certification, or production-readiness claim. Existing PR #178 and PR #179 remain draft and unmerged pending implementation and review.
