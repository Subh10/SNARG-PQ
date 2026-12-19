# Tenant Membership Authority — Schema and Lifecycle Design

**Status:** proposed design for implementation review; not a production migration.
**Applies to:** first shared-pool SaaS reference deployment using Keycloak OIDC for human authentication and SNARG-PQ-owned membership/policy authority.
**Tracking:** issue #177; prototype PR #179.

**Canonical reconciliation:** `AUTHORITY_SCHEMA_RECONCILIATION_DECISION.md` selects `snarg_control` and supersedes conflicting identifier and naming assumptions in this earlier conceptual draft. This document remains useful for lifecycle, provisioning, authorization, and acceptance requirements, but its UUID-based `authority_*` examples below are not the selected first-deployment schema and must not be implemented literally. Use the decision's mapping: bounded opaque text tenant IDs; opaque internal identifiers (bigint in the current prototype); immutable principal class; and `snarg_control.*` objects. `aegis_authority` migration 0015 is noncanonical.

## 1. Authority boundaries

- Keycloak authenticates a human and supplies a validated immutable `(issuer, subject)` identity.
- SNARG-PQ owns tenant lifecycle, principal records, tenant memberships, role assignments, operation permissions, and authorization audit.
- The broker is the only service allowed to turn a validated principal plus a current authorization decision into a signed database assertion.
- PostgreSQL independently verifies the assertion and its live transaction binding. A GUC, request field, Keycloak group, email, or unverified token claim is never authority.

Use one authoritative SNARG-PQ PostgreSQL membership store for the first reference deployment. The broker and database verifier must consult the same committed membership state/version. Do not introduce a second eventually consistent membership database for the first implementation.

## 2. Proposed relational entities

**Superseded identifier sketch:** the UUID statement and `authority_*` names in the original draft below are retained as historical conceptual notation only. They conflict with the selected `snarg_control` model and are not implementation instructions. For the first deployment, follow the canonical mapping and identifier policy in `AUTHORITY_SCHEMA_RECONCILIATION_DECISION.md`. The lifecycle and security invariants in the sections below remain requirements where they do not conflict with that decision. All timestamps are `timestamptz` in UTC; use restrictive foreign keys and never cascade-delete security principals, memberships, role assignments, or audit history. Exact production DDL, indexes, constraints, and grants remain subject to migration review.

### `authority_tenants`

One row per customer tenant.

- `tenant_id UUID PRIMARY KEY`
- `tenant_key TEXT NOT NULL UNIQUE` — stable operator-facing slug; never used as an authentication credential
- `display_name TEXT NOT NULL`
- `status TEXT NOT NULL` — `provisioning`, `active`, `suspended`, `closed`
- `membership_version BIGINT NOT NULL DEFAULT 1` — monotonically increasing authorization epoch
- `created_at`, `updated_at`, `activated_at`, `closed_at TIMESTAMPTZ`
- `created_by_principal_id UUID NULL` — nullable for initial bootstrap, with bootstrap recorded in audit

Tenant state transitions: `provisioning -> active -> suspended -> active -> closed`; `provisioning -> closed` is allowed. `closed` is terminal. Closed tenants cannot authenticate, receive new memberships, or obtain assertions. Suspension blocks all new assertions immediately. Reactivation requires an audited privileged operation.

### `authority_principals`

One row per immutable external identity. For OIDC humans, identity is the exact configured issuer plus subject pair.

- `principal_id UUID PRIMARY KEY`
- `identity_kind TEXT NOT NULL` — initially `oidc_human`; future workload kinds are separate reviewed profiles
- `issuer TEXT NOT NULL` — canonical configured issuer URL
- `subject TEXT NOT NULL` — exact OIDC `sub`, case-sensitive
- `status TEXT NOT NULL` — `active`, `suspended`, `disabled`
- `created_at`, `updated_at`, `last_authenticated_at TIMESTAMPTZ`
- `version BIGINT NOT NULL DEFAULT 1`
- `attributes JSONB NOT NULL DEFAULT '{}'` — non-authoritative display/profile metadata only; never store authorization decisions here

Constraints: unique `(identity_kind, issuer, subject)`; issuer must match a broker-configured allowlist; subject must be non-empty and bounded. Email, preferred username, display name, Keycloak group, and mutable profile attributes are not keys. A principal may have memberships in multiple tenants, but each membership must be explicit.

Principal state transitions: `active <-> suspended`; `active/suspended -> disabled`. `disabled` is terminal for the initial profile; re-onboarding after disablement creates a separately reviewed recovery process rather than silently reusing the identity. Suspended or disabled principals receive no new assertions.

### `authority_memberships`

One row per principal-to-tenant relationship.

- `membership_id UUID PRIMARY KEY`
- `tenant_id UUID NOT NULL REFERENCES authority_tenants`
- `principal_id UUID NOT NULL REFERENCES authority_principals`
- `status TEXT NOT NULL` — `invited`, `active`, `suspended`, `revoked`, `expired`
- `membership_version BIGINT NOT NULL DEFAULT 1`
- `created_at`, `updated_at`, `activated_at`, `suspended_at`, `revoked_at`, `expires_at TIMESTAMPTZ`
- `created_by_principal_id UUID NULL`
- `revocation_reason TEXT NULL`

Canonical first-deployment episode rule (supersedes the earlier single-row uniqueness sketch): preserve every revoked membership row as terminal history. A separately authorized and audited re-provisioning creates a new membership ID/row; it never reactivates or rewrites the revoked episode. Enforce at most one non-revoked episode per `(tenant_id, principal_id)` with a partial unique index covering `active` and `suspended` rows. This prevents a second live membership from bypassing a suspension while allowing a new episode after terminal revocation. The current prototype has no `invited` or `expired` status; invitation state belongs in the separately designed invitation workflow.

Membership state transitions in the current prototype: `active -> suspended/revoked`; `suspended -> active/revoked`; `revoked` is terminal. Every status change and every new membership episode increments the tenant authorization epoch in the same transaction. Re-provisioning requires an explicit administrative decision and an audit event, and grants no roles by default; role assignments must be separately approved. **Prototype limitation:** the current SQL PoC does not implement the administrative provisioning service or atomically couple membership insertion to an actor-attributed `authority_audit` event. Its direct INSERT in the contract test is fixture-level behavior only. Production acceptance requires a narrowly privileged provisioning operation that validates the administrator, creates the new episode, appends the audit event in the same transaction, and fails closed if the audit write fails; direct runtime INSERT must remain denied.

An active membership is necessary but not sufficient for access: it must also have an active tenant, active principal, and permission for the requested operation.

### `authority_roles`

Roles are tenant-scoped policy bundles, not global identity claims.

- `role_id UUID PRIMARY KEY`
- `tenant_id UUID NOT NULL REFERENCES authority_tenants`
- `role_key TEXT NOT NULL`
- `display_name TEXT NOT NULL`
- `description TEXT NOT NULL DEFAULT ''`
- `is_system_role BOOLEAN NOT NULL DEFAULT FALSE`
- `status TEXT NOT NULL` — `active`, `disabled`
- `created_at`, `updated_at TIMESTAMPTZ`

Constraint: unique `(tenant_id, role_key)`. Initial role templates may be seeded for each tenant, but a role is never trusted because Keycloak emits a group or role with the same name. Changes to role definitions invalidate tenant authorization decisions by incrementing tenant `membership_version`.

### `authority_permissions` and `authority_role_permissions`

`authority_permissions` is a controlled catalog of exact operation scopes:
- `permission_id UUID PRIMARY KEY`
- `operation_scope TEXT NOT NULL UNIQUE` — e.g. `telemetry.events.read`, `telemetry.events.export`, `connector.approvals.review`
- `description TEXT NOT NULL`
- `status TEXT NOT NULL` — `active`, `retired`

`authority_role_permissions` binds a role to a permission:
- `role_id UUID NOT NULL REFERENCES authority_roles`
- `permission_id UUID NOT NULL REFERENCES authority_permissions`
- `created_at TIMESTAMPTZ NOT NULL`
- primary key `(role_id, permission_id)`

Use exact scopes for the initial profile. No implicit wildcard, prefix match, or model-generated permission expansion. A retired permission denies new assertions. Role-permission changes increment the owning tenant's `membership_version` in the same transaction.

### `authority_membership_roles`

Assigns one or more tenant roles to a membership:

- `membership_id UUID NOT NULL REFERENCES authority_memberships`
- `role_id UUID NOT NULL REFERENCES authority_roles`
- `created_at TIMESTAMPTZ NOT NULL`
- `created_by_principal_id UUID NULL`
- primary key `(membership_id, role_id)`

Enforce that the assigned role belongs to the same tenant as the membership (using a composite foreign key or a database constraint trigger). Assignment/removal increments the membership and tenant authorization versions in the same transaction. Memberships with no active roles have no operation permissions.

### `authority_audit_events`

Append-only security audit for tenant/principal/membership/role/permission lifecycle and authorization administration.

- `event_id UUID PRIMARY KEY`
- `tenant_id UUID NULL` — null only for global/bootstrap events
- `actor_principal_id UUID NULL` — null only for bootstrap/system actors with explicit actor kind
- `actor_kind TEXT NOT NULL` — `human_admin`, `system_provisioner`, `break_glass`
- `event_type TEXT NOT NULL`
- `target_type TEXT NOT NULL` and `target_id UUID NULL`
- `occurred_at TIMESTAMPTZ NOT NULL`
- `request_id TEXT NULL` and `decision_id UUID NULL`
- `before_version BIGINT NULL`, `after_version BIGINT NULL`
- `outcome TEXT NOT NULL` — `success` or `denied`
- `reason_code TEXT NOT NULL`
- `metadata JSONB NOT NULL DEFAULT '{}'` — allowlisted non-secret metadata only

Runtime application roles must not UPDATE or DELETE audit events. Use a dedicated writer path with least privilege, append-only enforcement, bounded retention, backup, and tamper-evidence controls. Never write bearer tokens, authorization codes, private key material, or raw session credentials into audit metadata.

## 3. Invitation and provisioning lifecycle

The first reference profile uses explicit SNARG-PQ administrative provisioning. Authentication in Keycloak does not auto-create tenant membership.

An invitation workflow should use a separate `authority_membership_invitations` table when implemented, containing only a cryptographic hash of a high-entropy, single-use invitation token, tenant, intended principal identity (or verified invitation address pending identity binding), proposed role set, expiry, creator, and consumed/revoked timestamps. Never store the raw token. Bind acceptance to a successfully authenticated `(issuer, subject)` and require the invitation's tenant and role grant to be approved. Consume the token and activate membership atomically.

Tenant bootstrap, principal linking, membership creation, invitation acceptance, role assignment, suspension, revocation, and tenant closure must all run through audited administrative service operations. No public API may accept an arbitrary principal ID and grant it tenant membership without an authenticated, authorized administrative decision.

SCIM 2.0 and Keycloak group synchronization are deferred. If later introduced, they are provisioning adapters that write audited SNARG-PQ membership records; raw SCIM/Keycloak groups never become the runtime authorization source. Define deprovisioning, conflict resolution, replay, and outage semantics before enabling sync.

## 4. Authorization decision algorithm

For each database assertion request, the broker must:

1. Validate the OIDC token against the single operator-configured Keycloak issuer/client profile, including signature, algorithm, issuer, audience, expiry, not-before, and required flow-specific checks.
2. Resolve `(identity_kind, issuer, subject)` to exactly one active principal.
3. Resolve the requested tenant to exactly one active tenant. The requested tenant is an input selector only, never evidence of authority.
4. Resolve the principal's membership for that tenant and require `status = active` and any configured expiry to be in the future.
5. Resolve active role assignments and require the exact requested operation scope through active role-permission records.
6. Read tenant, principal, and membership versions in the same consistent authorization snapshot. Derive the assertion's membership/authorization epoch from committed state.
7. Create a decision ID and audit outcome. If the required audit write fails, deny issuance.
8. Bind the decision and epoch to the transaction challenge and sign the assertion only after all checks succeed.

Any missing row, ambiguous identity, inactive state, unknown/retired permission, expired membership, policy error, dependency outage, or audit failure is deny-by-default. Do not infer access from an email domain, Keycloak group, request header, JWT custom tenant claim, environment variable, or AI-agent output.

## 5. Revocation and stale-assertion defense

Checking membership only at broker issuance is not enough if a membership is revoked while a database transaction or short-lived assertion is still valid.

For the initial implementation, the PostgreSQL verifier must compare the assertion's tenant/principal/membership authorization epoch with the current protected authority version inside the same transaction before allowing tenant data access. The verifier must also require current active tenant, principal, and membership states. The authority tables are not readable or writable by untrusted runtime roles; the verifier uses a narrowly scoped, audited trusted function.

Every tenant, principal, membership, role-permission, and membership-role change that can affect access must atomically increment the appropriate authorization epoch. A stale assertion fails closed. If a future deployment separates membership storage from the database verifier, it must provide a reviewed revocation propagation protocol and a documented maximum stale-authorization window; it cannot silently remove the online check.

Concurrent revocation tests must cover ordering: if revocation commits before verifier authorization, access is denied; if authorization commits first, the maximum already-authorized transaction duration must be bounded and documented. Long-running transactions must be limited or explicitly revalidated.

## 6. Roles and initial permission policy

Start with a small explicit role template, for example:

- `tenant_owner`: tenant administration and membership/role management, with strong re-authentication for sensitive operations.
- `security_admin`: security configuration and response-policy administration, without automatic billing or ownership transfer.
- `security_analyst`: read and investigate permitted security telemetry; no destructive response actions by default.
- `operator`: execute only explicitly assigned operational scopes.
- `auditor`: read-only access to explicitly approved audit and evidence scopes.

These are suggested templates, not universal fixed grants. Each role's exact permission list must be reviewed and seeded explicitly. No role automatically receives every permission, and no model-generated recommendation can grant a permission. High-risk actions (tenant closure, role grants, key rotation, connector credential changes, response execution) require separate step-up/re-authentication and audited approval policy.

## 7. Database privilege and isolation requirements

- Own authority tables with dedicated `NOLOGIN`, `NOSUPERUSER`, `NOBYPASSRLS` roles.
- Runtime API roles cannot directly modify tenant, principal, membership, role, permission, epoch, or audit tables.
- Broker identity receives read-only membership/policy access plus narrowly scoped decision/audit functions; it does not receive arbitrary membership-administration rights.
- Provisioning/admin identity is separate from the broker identity and requires explicit administrative authorization.
- Verifier functions are narrowly scoped, fixed-search-path, least-privilege entry points; no PUBLIC execute or writable search-path exposure.
- Every SECURITY DEFINER function owner, role membership, RLS policy, direct table grant, default privilege, and ownership path must be catalog-audited.
- No runtime principal may be superuser, table owner, `BYPASSRLS`, or able to assume an authority owner role.
- The verifier must not rely on caller-settable tenant/actor GUCs. Any GUC is untrusted input/context only.

## 8. Required acceptance tests

Test against a real PostgreSQL instance using distinct non-owner, non-superuser, non-BYPASSRLS runtime identities:

- Same subject under two different issuers maps to two distinct principals.
- One principal can belong to multiple tenants only through separate active memberships.
- Tenant A principal cannot obtain a tenant B assertion by changing request tenant, JWT custom claims, GUCs, role names, or function parameters.
- Missing, invited, suspended, revoked, expired membership and disabled principal/tenant all deny.
- No role assignment or retired/unknown permission denies the requested operation.
- Role grant/removal, membership suspension/revocation, principal suspension, and tenant suspension invalidate prior authorization epochs.
- Concurrent role change/revocation races are serialized or fail closed.
- Broker or audit-store outage denies assertion issuance.
- Direct SQL cannot read or mutate authority tables or call a generic signing function.
- Audit is append-only to runtime identities and records successful and denied administrative transitions without secrets.
- Connection-pool reuse, transaction rollback, cancellation, reconnect, PgBouncer transaction pooling, and stale assertion replay cannot transfer identity.
- All legacy tenant/actor GUC tampering tests continue to fail closed.

## 9. Deferred decisions and explicit non-goals

- Exact SQL DDL, index choices, partitioning, audit retention, and backup/restore procedures require migration review and operational sizing.
- Exact administrator bootstrap and break-glass model require a separate threat model; do not create a universal hidden super-admin.
- Workload identity schema and SPIFFE/SPIRE or mTLS adapter are separate from human OIDC tables.
- SCIM, group synchronization, external customer-managed membership authority, multi-region writes, and cross-region revocation are deferred.
- This design does not approve the current assertion wire format, pgsodium provider, production key custody, migration conversion, PR merge, or production deployment.

## Decision summary

Keycloak OIDC proves the human principal. SNARG-PQ's own versioned relational authority proves tenant membership and exact operation permission. The broker signs only that server-derived decision. PostgreSQL checks both the signature/transaction binding and the current authorization epoch. Revocation must invalidate stale assertions, not merely wait for token expiry.