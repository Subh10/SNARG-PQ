# PostgreSQL Tenant Authority — Logical Schema Proposal

**Status:** Proposed logical schema; review required before executable DDL  
**Parent decision:** `POSTGRES_TENANT_AUTHORITY_DECISION.md`  
**Scope:** Shared-SaaS tenant, principal, membership, grant, and provisioning-audit authority

This document defines a reviewable logical data model. It is not a migration, production schema, authorization implementation, or deployment approval. Do not convert existing tenant RLS policies or repository code until the trust-boundary prototype and schema review gates in the parent decision are satisfied.

## Design constraints

- PostgreSQL is the canonical authority for tenant lifecycle, principal identity references, membership, and SNARG-PQ grants.
- OIDC/workload credentials authenticate a principal; identity-provider claims do not directly grant SNARG-PQ membership or permissions.
- The broker authorizes against current authority state before issuing a signed, short-lived, transaction-bound assertion for the shared-pool profile.
- Control-plane provisioning writes are separate from broker authorization lookups and ordinary application runtime access.
- Tenant and principal identifiers are opaque, immutable application-generated identifiers. Email, display names, mutable usernames, and client-provided tenant IDs are not identity proof.
- All lifecycle changes are attributable and auditable. Revocation must prevent new broker assertions after the authority transaction commits.
- The model must support human, service, and worker/agent principals without conflating authentication identity with tenant role.

## Proposed relations

### 1. `tenants`

One row per tenant.

| Attribute | Logical requirement |
|---|---|
| `tenant_id` | Immutable primary key |
| `display_name` | Human-readable label; never used as an authorization key |
| `lifecycle_state` | `provisioning`, `active`, `suspended`, or `disabled` |
| `created_at`, `updated_at` | Database timestamps |
| `created_by` | Authenticated control-plane actor reference |
| `lifecycle_version` | Monotonic version for optimistic concurrency/cache invalidation |

Constraints: tenant ID cannot be reassigned; invalid lifecycle transitions are rejected by the controlled provisioning boundary. A suspended or disabled tenant cannot receive new broker assertions.

### 2. `principals`

One row per immutable external human or workload identity known to SNARG-PQ.

| Attribute | Logical requirement |
|---|---|
| `principal_id` | Immutable primary key |
| `principal_type` | `human`, `service`, or `worker` |
| `identity_issuer` | Canonical issuer/namespace validated by the authentication adapter |
| `identity_subject` | Immutable subject within that issuer namespace |
| `lifecycle_state` | `active` or `disabled` |
| `created_at`, `updated_at` | Database timestamps |
| `disabled_at` | Nullable lifecycle timestamp |

Identity uniqueness is based on the normalized issuer plus immutable subject (and the explicitly modeled identity namespace/type where required). Email and display name must not be unique identity keys. Do not silently merge principals when an external subject changes; require an audited linking/migration operation.

For OIDC humans, issuer plus subject is the stable key. For workloads, use a validated workload identity namespace/URI with issuer semantics defined by its adapter. The exact normalization rules must be specified and tested before DDL.

### 3. `tenant_memberships`

One row for the relationship between a tenant and a principal.

| Attribute | Logical requirement |
|---|---|
| `tenant_id`, `principal_id` | Composite primary key and foreign keys |
| `membership_state` | `invited`, `active`, `suspended`, or `revoked` |
| `valid_from`, `valid_until` | Explicit validity interval |
| `provisioning_source` | `platform_admin` initially; future configured adapters may be enumerated |
| `created_at`, `updated_at` | Database timestamps |
| `changed_by` | Authenticated control-plane actor reference |
| `version` | Monotonic row version |

A membership is authorizing only when the tenant and principal are active, the membership state is active, and the validity interval includes the authorization decision time. A unique tenant/principal relationship avoids ambiguous simultaneously active memberships; lifecycle history is preserved in the audit relation. Reactivation is an explicit audited state transition, not an implicit duplicate insert.

### 4. `authorization_grants`

Explicit tenant-scoped permissions assigned to a membership. A grant must not be interpreted as a free-form role string.

| Attribute | Logical requirement |
|---|---|
| `tenant_id`, `principal_id`, `grant_id` | Stable key; composite FK to membership |
| `permission` | Versioned permission identifier from a controlled registry |
| `resource_scope` | Typed, schema-versioned structured scope; never executable SQL |
| `grant_state` | `active`, `suspended`, or `revoked` |
| `valid_from`, `valid_until` | Explicit validity interval |
| `created_at`, `created_by` | Database timestamp and authenticated control-plane actor |
| `version` | Monotonic version |

The broker evaluates permission identifiers and typed scope using application policy code. Unknown permissions, malformed scope, expired grants, and ambiguous policy versions deny by default. Role names, if exposed as product conveniences, must expand into explicit permissions and must not bypass this relation.

### 5. `tenant_authority_audit_events`

Append-only audit trail for tenant and authority lifecycle changes.

Required logical fields:
- immutable event ID;
- tenant ID when the event is tenant-scoped (nullable only for global tenant bootstrap events);
- event type and schema version;
- target principal and membership/grant identifiers where applicable;
- authenticated actor identity and actor type;
- control-plane request/change reference and idempotency key;
- before/after state or a bounded, redacted change summary;
- outcome and stable reason code;
- database occurrence timestamp.

Audit records must not contain passwords, bearer tokens, raw OIDC tokens, signing keys, private claims, or unnecessary personal data. Ordinary runtime roles cannot update/delete events or write arbitrary administrative events. The audit write path must be atomic with the authority mutation and protected by dedicated ownership/privileges. External tamper-evident retention is a separate deployment control.

## Relationship summary

- One tenant has many memberships.
- One principal may have memberships in multiple tenants.
- One membership has zero or many explicit authorization grants.
- Each grant is constrained by a composite foreign key to the same tenant/principal membership.
- Authority lifecycle mutations produce attributable audit events.
- Broker reads are limited to the tenant, principal, membership, and grant rows required for the requested decision.
- Platform-admin provisioning uses a separate narrowly scoped control-plane identity; ordinary broker lookup and application runtime identities cannot perform provisioning writes.

## Required indexes and constraints

The eventual DDL review must include:
- primary/unique indexes for immutable tenant and principal identifiers;
- unique normalized principal issuer/subject identity key;
- membership lookup index by tenant and principal, including state/validity access patterns;
- grant lookup index by tenant, principal, permission, state, and validity;
- audit indexes by tenant/time and target principal/time;
- composite foreign keys preserving tenant consistency;
- checks for enumerated states, positive versions, valid time intervals, nonempty identifiers, and JSON/object scope shape where JSONB is selected;
- explicit collation/normalization behavior for issuer and subject identity keys;
- deterministic handling of concurrent membership revocation and broker assertion issuance.

Partial indexes may be used for active lookup paths, but they must not replace authoritative state checks. Avoid using a partial unique index as the only mechanism to represent historical membership transitions.

## Roles and privilege boundary to design

The DDL proposal must name responsibilities, not deployment-specific login names:

1. **Schema owner:** dedicated NOLOGIN role; owns authority tables and controlled functions; not used by the application.
2. **Provisioning owner:** dedicated NOLOGIN role with only the authority mutation privileges needed by reviewed provisioning routines.
3. **Provisioning service login:** narrowly scoped control-plane identity; can invoke approved provisioning routines but cannot assume schema-owner privileges.
4. **Broker lookup login:** read-only access to the minimum authority data, or narrowly scoped read routines; cannot mutate tenant authority.
5. **Runtime application login:** no direct authority mutation, no signing-key access, no ownership, no BYPASSRLS, no privileged role membership.
6. **Migration administrator:** deployment-only identity, not a runtime credential.

Final grants, RLS policy placement, SECURITY DEFINER ownership, safe search paths, PUBLIC revocations, default privileges, schema CREATE rights, and function EXECUTE grants require a separate live privilege audit. Do not assume RLS alone protects authority tables from their owners or privileged roles.

## Authorization and revocation transaction semantics

The implementation must define a linearization point shared by authority changes and broker issuance:
- Broker authorization reads a consistent authority snapshot and evaluates tenant, principal, membership, and grant state.
- A committed suspension/revocation must prevent subsequent assertions.
- If broker issuance races with a membership/grant revocation, locking/version checks or an equivalent serializable protocol must make the outcome deterministic and testable.
- Any cache must be bounded and version-aware; stale positive authorization cannot outlive the documented revocation bound.
- Existing signed assertions remain bounded by their short expiry and database-side transaction/session/replay verification. The product must explicitly document this in-flight authorization window.

## Decisions still required before executable DDL

1. Exact principal identity normalization and whether a principal may have multiple independently authenticated identity bindings.
2. Whether tenant owner/admin roles are represented only as grant bundles or need a separately versioned role-assignment relation.
3. Invitation state, expiry, acceptance, and whether invitations create a principal only after successful external authentication.
4. Platform-admin bootstrap, MFA/strong-authentication requirements, approval policy for sensitive lifecycle operations, and administrator recovery.
5. Audit retention, external anchoring, privacy minimization, and export requirements.
6. Broker authorization/revocation concurrency protocol and maximum cache/assertion lifetime.
7. Database ownership, RLS placement, controlled procedure boundaries, and live ACL attestation.
8. Exact production signing/verifier provider, deterministic assertion encoding, and supported managed PostgreSQL profiles.

## Acceptance tests required for the first DDL PR

- Tenant bootstrap is idempotent and attributable; unauthorized callers cannot create tenants.
- A principal cannot obtain tenant access solely from a client tenant selector, email, OIDC group claim, or unverified workload string.
- Missing, disabled, suspended, expired, and revoked tenant/principal/membership/grant states deny.
- A principal with membership in tenant A cannot read or mutate tenant B authority or product data.
- A membership in one tenant cannot reference a grant in another tenant.
- Concurrent revoke-versus-authorize tests demonstrate the documented linearization point.
- Repeated provisioning requests with the same idempotency key do not create duplicate tenants, memberships, grants, or audit events.
- Application runtime and broker lookup roles cannot mutate authority, assume provisioning roles, bypass RLS, or alter audit history.
- Audit event and authority mutation commit or roll back atomically.
- Empty-database and supported-upgrade migration tests pass on each supported PostgreSQL version.

## Non-claims

This proposal does not implement tables, broker authorization, provisioning APIs, RLS integration, migrations, key custody, or production isolation. The current experimental `aegis.tenant_id` policies remain unsafe as an identity authority until replaced by the separately reviewed trusted-broker verifier path. Do not deploy this proposal as SQL or infer production readiness from documentation review.
