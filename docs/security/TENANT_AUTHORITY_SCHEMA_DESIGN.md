# SNARG-PQ Tenant Authority Schema — Design Gate

**Status:** proposed schema contract; not implemented or approved for production.
**Parent:** PostgreSQL tenant identity release blocker #177.
**Implementation branch:** `security/tenant-authority-schema`, based on the current integration candidate `3094bdeedb1acdacf5fa1a484f348a72698c349c`.
**Boundary:** this design is separate from the experimental verifier in PR #179. It does not authorize changes to `main`, the existing 14 migrations, or the six application repository paths.

## 1. Authority decision

- An OIDC-compatible identity provider authenticates human identities.
- SNARG-PQ's protected PostgreSQL control plane is authoritative for tenant lifecycle, principal linkage, membership, and operation-level permissions.
- The immutable human principal key is the exact validated `(issuer, subject)` pair. Email and display name are mutable profile attributes and are never keys.
- Service and worker principals use separately authenticated workload identities. Their immutable key is a normalized workload identity URI, not a human OIDC subject.
- A requested tenant ID is only a selector. It is never evidence of membership.
- The broker issues no database assertion until authentication, principal status, tenant status, active membership, and operation permission have all been checked against this authority.
- If authentication, authority lookup, authorization, audit persistence, or signing is unavailable, issuance fails closed.

## 2. Minimum relational model

### `tenants`
- Primary key: opaque, immutable `tenant_id`.
- Unique normalized tenant slug; display name is mutable.
- Lifecycle: `provisioning`, `active`, `suspended`, `closed`.
- Creation/update timestamps and optimistic row version.
- Closed tenant IDs are never reused. Tenant suspension immediately denies new assertions.

### `principals`
- Primary key: opaque, immutable `principal_id`.
- Actor class: `human`, `service`, or `worker`.
- Authentication namespace and immutable subject; unique composite key on namespace + subject.
- Lifecycle: `active`, `suspended`, `revoked`.
- Optional profile metadata is non-authoritative and must not participate in identity matching.
- Human rows store the validated OIDC issuer + subject. Workload rows store the exact configured workload identity URI and adapter namespace.

### `tenant_memberships`
- Composite uniqueness on tenant + principal; foreign keys to tenant and principal.
- Lifecycle: `active`, `suspended`, `revoked`.
- Membership role is a constrained local role identifier; role alone is not a bypass around operation-level permission checks.
- Effective membership requires active tenant, active principal, and active membership at authorization time.
- Revocation and suspension take effect for every subsequent broker decision. Already-issued assertions remain limited by their short expiry and the lifetime of their bound database transaction.

### `tenant_roles` and `tenant_role_permissions`
- Roles are tenant-scoped and have stable opaque IDs plus unique tenant-local names.
- Permission rows bind a role to an exact operation scope (not a free-form wildcard).
- Permission keys use a versioned namespace, e.g. `resource.operation`; unknown scopes deny.
- The initial built-in role catalog must be explicit and migration-seeded. No implicit `owner` or wildcard grant is inferred from a client claim.
- Custom roles are a later feature; initial provisioning uses only the reviewed built-in catalog.

### `tenant_authority_audit_events`
- Append-only events for tenant, principal, membership, role, permission and provisioning lifecycle changes.
- Include actor principal, tenant (nullable only for platform-level tenant creation), event type, decision/reason code, correlation ID, timestamp and non-secret structured metadata.
- No bearer tokens, private claims, signing material, or unnecessary personal data.
- Runtime roles cannot update, delete, truncate, own, or directly insert authority records. Approved control-plane functions write state and matching audit events atomically.

## 3. Provisioning and lifecycle semantics

1. Tenant creation is performed only by an authenticated platform-administrator control-plane workflow. Creation and its audit event are one transaction.
2. Principal linkage is performed only after the authentication adapter has validated the upstream credential or workload identity. The caller cannot choose an arbitrary issuer/subject pair to impersonate another principal.
3. Membership activation requires an active tenant and active principal. The control-plane workflow writes the membership and audit event atomically.
4. Membership suspension/revocation increments the tenant/principal authority version and writes an audit event in the same transaction. Broker authorization reads current state; cached decisions must not outlive the documented revocation bound.
5. Tenant suspension, principal suspension/revocation, or membership suspension/revocation denies new assertions immediately after the committing transaction becomes visible.
6. No invitation, delegated administration, SCIM conflict resolution, emergency break-glass, or offline membership fallback is included in this first schema. Those require separate threat models and explicit lifecycle semantics.
7. Database constraints and privileged functions enforce legal state transitions; application-only checks are insufficient.

## 4. Database privilege boundary

- A dedicated `NOLOGIN`, `NOSUPERUSER`, `NOBYPASSRLS` owner owns authority tables and narrowly scoped control-plane functions.
- Broker runtime receives only the minimum read access needed for authorization and EXECUTE on specific decision/provisioning functions; it receives no table ownership, DDL, direct lifecycle mutation, or role-switching capability.
- Application runtime cannot provision tenants, link principals, mutate memberships, change role permissions, or forge audit events.
- PUBLIC function execution is revoked; every SECURITY DEFINER function uses a fixed safe search path and a dedicated least-privilege owner.
- No authority decision is derived from caller-settable GUCs, request headers, environment variables, database login names shared by tenants, or unverified JWT claims.
- Live catalog ACL/ownership/role-membership attestation is required after migration in each deployment profile.

## 5. Broker decision contract

Input: validated authentication result (not raw caller claims), requested tenant selector, exact operation scope, and a live database challenge.

The broker must:
1. Validate upstream credential signature, issuer, audience, allowed algorithm/key ID, time bounds, nonce/state requirements and immutable subject.
2. Resolve the principal by exact authentication namespace + immutable subject.
3. Read tenant, principal and membership lifecycle state from the authoritative store.
4. Resolve the exact operation permission from the active membership's role/permission mapping.
5. Bind the allow decision to a one-time PostgreSQL challenge, backend PID and top-level transaction ID.
6. Sign only the fixed versioned assertion schema using a KMS/HSM-backed key. No generic caller-supplied claims signing endpoint is allowed.
7. Emit a decision audit record without credentials or sensitive claims.

Any missing, ambiguous, stale, suspended, revoked, unknown or unavailable authority input denies issuance.

## 6. Required schema and broker tests

- Duplicate issuer + subject and duplicate workload identity cannot create two principals.
- Email/display-name changes do not change principal identity.
- Caller-supplied tenant, role, actor class, issuer or subject cannot create or expand authority.
- Inactive tenant, suspended/revoked principal, missing/suspended/revoked membership, and missing operation permission all deny.
- Tenant A membership cannot authorize tenant B, including when tenant B is explicitly requested.
- Concurrent membership revocation and authorization serialize so no decision begun after revocation commit is allowed.
- State mutation and its audit event commit or roll back atomically.
- Runtime roles cannot directly mutate authority tables, write audit events, alter functions, assume owner roles, or bypass RLS.
- Every control-plane function rejects invalid lifecycle transitions and unknown permission scopes.
- Property-based and adversarial tests cover duplicate provisioning, concurrent provisioning, revocation races and row-version conflicts.

## 7. Implementation gates

1. Review and approve this schema contract and the built-in role/permission catalog.
2. Add a new forward-only migration after migration 0014; do not rewrite historical migrations.
3. Add migration smoke tests and non-owner runtime privilege tests.
4. Implement the authentication adapter against a selected OIDC provider only after provider configuration and validation requirements are explicit.
5. Implement the membership/operation authorization repository against these tables.
6. Implement the broker and KMS/HSM signing adapter only after steps 1–5 pass.
7. Convert all affected RLS/SECURITY DEFINER paths and six PgPool repositories as a separately reviewed, coherent integration.
8. Obtain independent PostgreSQL security review and live-database ACL attestation.

**Release decision:** design only. No production authority schema, broker, OIDC integration, or production tenant isolation is claimed by this document.
