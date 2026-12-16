# Architecture Decision: PostgreSQL as Canonical Tenant Authority

**Status:** Accepted direction; implementation and schema review required  
**Decision scope:** First supported shared-SaaS deployment profile for SNARG-PQ  
**Related work:** PR #179 (transaction-bound PostgreSQL identity proof of concept), PR #175 (platform integration candidate), issue #177 (identity broker)

## Context

The inspected integration candidate does not provide an evidenced authoritative tenant-membership and operation-authorization model. Existing RLS policies and privileged routines still trust caller-settable `aegis.tenant_id` context in ten migrations, and six PgPool repository modules establish that context with `set_config`.

A signed assertion proves only that an approved signer issued it. It does not independently prove that the authenticated principal is currently a member of the requested tenant or is authorized for the requested operation. That authorization decision needs one canonical source.

## Decision

For the first shared-SaaS deployment profile, **PostgreSQL is the canonical system of record for SNARG-PQ tenants, principals, tenant memberships, and SNARG-PQ authorization grants**.

External identity systems authenticate people and workloads. They do not independently grant SNARG-PQ tenant membership merely because an identity token contains a tenant, group, role, or organization claim.

The identity broker will:
1. Validate the external credential using a configured human or workload authentication adapter.
2. Resolve the immutable principal key from the validated identity: issuer plus subject for humans/OIDC identities, or a validated workload identity URI for services and agents.
3. Resolve the requested tenant and active membership from the canonical PostgreSQL authority.
4. Evaluate the requested operation against active membership and explicit SNARG-PQ grants.
5. Issue a narrowly scoped, short-lived, challenge-bound assertion only after all checks succeed.
6. Record an auditable authorization decision without logging bearer credentials or private claims.

A tenant identifier supplied by a client is a requested resource selector only. It is never proof of membership. Unknown, suspended, disabled, expired, or unauthorized identities fail closed.

## Initial provisioning model

The initial shared-SaaS release will use an **audited platform-admin control-plane workflow** for tenant creation and membership administration.

- Only a separately authenticated and explicitly authorized platform administrator may create a tenant or initiate/approve initial membership provisioning through the control plane.
- Platform administration is distinct from tenant-owner and tenant-admin permissions. A platform administrator does not become a member of every tenant and receives no implicit tenant data access.
- Each provisioning or lifecycle operation records the authenticated administrator/principal, target tenant and principal, requested change, outcome, timestamp, and a reason or change reference. Secrets and bearer credentials must not be recorded.
- The control plane uses a dedicated, narrowly scoped provisioning service identity. Application request roles and ordinary broker lookup identities cannot write tenant authority records or assume the provisioning identity.
- The initial release does not provide self-service tenant creation, implicit first-user administrator elevation, or unaudited direct SQL administration. Any tenant-owner invitation/approval workflow must be explicitly authorized and audited before it is exposed.
- Tenant suspension, principal deactivation, membership revocation, and grant removal must prevent new broker assertions after the authority transaction commits. Short assertion lifetimes and verifier policy bound already-issued authorization.
- SCIM, directory synchronization, and automated OIDC group mapping are later provisioning adapters, not alternate authorities. When introduced, they must be explicitly configured, authenticated, least-privilege, idempotent, auditable, and governed by deterministic mapping and revocation rules.
- Emergency or break-glass access is not an implicit bypass. It requires a separately reviewed, strongly authenticated, time-bounded, and fully audited workflow before implementation.

This is the initial product provisioning policy, not a claim that its control-plane implementation already exists.

## Conceptual authority model

The schema design must represent at least these entities and relationships. This is a logical contract, not production SQL or a finalized migration.

- **Tenant:** immutable tenant identifier; lifecycle state (provisioning, active, suspended, disabled); creation and lifecycle audit metadata.
- **Principal:** immutable principal identifier; principal class (human, service, worker); stable external identity key; lifecycle state; timestamps. For federated human identities, the uniqueness key is the normalized issuer plus subject, not email or display name. Workload identities use their validated issuer/URI namespace.
- **Tenant membership:** tenant-to-principal relationship; explicit membership state; role or grant set; validity interval; provenance (manual administration, approved provisioning workflow, or configured federation mapping); created/changed actor and audit timestamps.
- **Authorization grant:** explicit tenant-scoped permission or permission-set assignment, with resource/action scope and lifecycle. Role names are conveniences; authorization checks must resolve to explicit permissions and deny by default.
- **Provisioning and audit records:** idempotent records for tenant creation, invitations or membership provisioning, role/grant changes, suspension, revocation, and break-glass events.

Required integrity properties:
- Stable primary keys and foreign keys; unique principal identity keys within their issuer namespace; unique active membership semantics; indexes for broker lookup paths.
- Membership and grants must be tenant-scoped and must not permit cross-tenant references.
- State transitions and grant changes are auditable and attributable to a separately authorized administrator or provisioning identity.
- Deactivation and revocation take effect for new broker assertions immediately after the authority transaction commits. Assertion lifetime and verifier policy bound any already-issued authorization.
- No self-service request, model output, HTTP header, environment variable, unverified token claim, or SQL GUC may create or elevate membership.
- Tenant authority tables have dedicated ownership and least-privilege access. Application request roles cannot directly mutate membership or grants.

## Provisioning and federation boundary

PostgreSQL remains canonical even when provisioning is automated:
- The initial trusted control-plane administrator workflow described above creates tenants and provisions memberships.
- OIDC group or organization claims may be inputs to a separately configured, auditable mapping policy; they are not automatically treated as SNARG-PQ grants.
- SCIM or directory synchronization may be added as a provisioning adapter. It must use an authenticated, least-privilege service identity, idempotent operations, explicit mapping rules, and revocation semantics.
- Invitations, tenant-owner bootstrap, support access, and emergency recovery require separate reviewed workflows. No default tenant, implicit first-user administrator, or hidden cross-tenant support bypass is permitted.
- The initial deployment must document platform-admin authorization, the control-plane workflow, membership approval semantics, and how an outage or conflicting provisioning event is handled.

## Database and broker trust boundaries

- The broker is the only component authorized to translate authenticated identity plus current membership/grants into a signed database assertion.
- The broker's authority lookup uses a dedicated database identity with read-only access to the minimum tenant/principal/membership/grant records needed for authorization. Provisioning writes use a separate control-plane identity.
- Runtime application roles cannot read or write signing keys, mutate authority records, access protected verifier tables, or invoke a generic arbitrary-claims signing function.
- Signing keys are held in KMS/HSM-backed custody with key IDs, rotation overlap, revocation, audit, and emergency procedures.
- The assertion uses an approved deterministic cross-language encoding, short validity, fixed issuer/audience, immutable subject, tenant, actor class, operation scope, key ID, and the one-time database challenge binding.
- PostgreSQL verifies the assertion and binds the verified identity to the current backend and top-level transaction. RLS and SECURITY DEFINER entry points derive identity only from that verified binding.
- Caller-settable `aegis.tenant_id` and `aegis.actor_subject_id` values are not identity evidence and must not remain as fallback authorization paths.
- The verifier provider must be selected for each supported PostgreSQL deployment profile based on managed-provider availability, support lifecycle, security review, and operational constraints. The pgsodium PoC is not automatically approved for production.

## Implementation sequence

1. Implement and threat-model the audited platform-admin provisioning control-plane boundary, including separation from tenant roles and narrowly scoped database permissions.
2. Define and review versioned PostgreSQL authority DDL, constraints, indexes, ownership, grants, RLS, audit events, and migration/rollback strategy.
3. Implement credential validation adapters for the selected OIDC and workload identity profiles. Keep identity-provider-specific code behind interfaces; do not hard-code a single vendor.
4. Implement the membership/grant repository and broker authorization decision. Add negative tests for missing membership, suspended tenant/principal, expired/revoked membership, and insufficient operation scope.
5. Select deterministic assertion encoding and publish cross-language positive/negative vectors. Select production signing-key custody and supported PostgreSQL verifier providers.
6. Integrate broker issuance and transaction-bound verification into the application transaction lifecycle.
7. Convert all ten identified migrations and six PgPool repository paths as a coherent security change. Remove GUC-based identity fallbacks.
8. Run adversarial tests for cross-tenant access, pooled-connection reuse, concurrency, rollback, cancellation, reconnect, replay, membership revocation, and privilege escalation.
9. Capture live-database role, ownership, ACL, RLS, SECURITY DEFINER, extension, and default-privilege attestations; obtain independent PostgreSQL security review.

## Acceptance criteria

This decision is implemented only when:
- A valid external identity without an active membership cannot obtain an assertion for that tenant.
- Client-supplied tenant, subject, role, actor type, issuer, or arbitrary claims cannot elevate authority.
- Membership and grant changes are auditable, revocation behavior is tested, and provisioning is authorized and idempotent.
- Every tenant-scoped RLS policy and privileged database entry point uses verified transaction identity, not caller-settable GUCs.
- No runtime role can mutate authority records, assume privileged roles, bypass RLS, or access signing keys.
- The complete migration and repository conversion passes exact-head CI and adversarial integration tests.
- Independent reviewers approve the complete database trust boundary and evidence.

## Consequences

**Benefits:** one authoritative and auditable authorization source; consistent enforcement across human, service, and agent identities; external IdP portability; clear separation of authentication, membership, and operation authorization.

**Costs and operational requirements:** PostgreSQL authority availability becomes part of the broker's authorization path; provisioning and lifecycle workflows must be built; broker lookups and authority changes require careful caching/revocation semantics; migration and deployment sequencing is security-sensitive.

**Non-goals:** this ADR does not claim the broker, authority schema, provisioning control plane, KMS/HSM integration, production verifier, migration conversion, or production tenant isolation is implemented. PR #179 remains an experimental verifier PoC and must remain draft/unmerged pending all production gates.
