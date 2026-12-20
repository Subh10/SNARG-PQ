# Trusted Tenant Authority — Schema Design Review

**Status:** design review of the isolated prototype; not a production migration or deployment approval.  
**Reviewed commit:** e27eba4cdf2b19e43cdb6ef2534f90174fb02cae  
**Scope:** tenant_authority_schema_prototype.sql, its adversarial contract, and the production identity-broker contract.  
**Decision context:** OIDC-compatible authentication establishes human identity; SNARG-PQ's protected PostgreSQL control plane is authoritative for tenant lifecycle, principal linkage, membership, roles, and operation permissions. Service and worker authentication remain separate adapters.

## 1. Review outcome

The prototype is a useful starting point. It separates tenant, principal, membership, role, permission, and audit records; uses issuer + immutable subject as the human identity key; distinguishes actor classes; models membership validity and terminal revocation; and tracks tenant authorization epochs separately from the permission-catalogue version.

**Do not promote this prototype directly into a production migration.** Lifecycle, provisioning, audit, and operational contracts must be specified and tested first. This review records unresolved decisions rather than silently inventing business rules.

## 2. Model decisions retained

| Area | Current design direction | Review |
|---|---|---|
| Human identity key | Exact validated issuer + immutable subject | Retain; email/display name are attributes, never keys. |
| Actor classes | human, service, worker | Retain separate authentication adapters and policy constraints. |
| Tenant lifecycle | active, suspended, disabled | Retain; disabled is terminal in the prototype. |
| Principal lifecycle | active, suspended, revoked | Retain; revoked is terminal. |
| Membership lifecycle | active, suspended, revoked, with not-before and optional expiry | Retain; revoked episodes remain immutable and re-provisioning creates a new episode. |
| Authorization | tenant membership + role assignment + active permission | Retain exact resource/action checks; no implicit wildcard grants. |
| Revocation consistency | per-tenant authority epoch and global catalogue version | Retain; decisions must bind to versions protected by the authorization transaction. |
| Audit | append-only authority events and authorization decisions | Retain as a starting point; retention, partitioning, export, and privacy policy remain open. |

## 3. Required design decisions before production DDL

### 3.1 Principal and issuer normalization
- Specify issuer canonicalization at the authentication adapter boundary. Store and compare the exact validated issuer; do not apply ad-hoc case folding or URL rewriting in SQL.
- Define uniqueness and lifecycle for external identity linking, including issuer migration and subject changes.
- For service/worker principals, define immutable workload identity namespaces and validation separately from OIDC human subjects.
- Decide whether one person may link multiple issuer/subject pairs to one internal principal. The current unique issuer+subject model assumes one external identity maps to one principal.

### 3.2 Membership and role lifecycle
- Specify allowed state transitions for tenants, principals, memberships, roles, and permissions. Revocation is terminal in the prototype, but the complete transition matrix is not yet defined.
- Decide whether suspended membership may be reactivated in place, whether expiry is terminal, and whether expiry may be extended. Preserve immutable history when a new episode is required.
- Specify role grant/revoke actor provenance, approval requirements, effective timestamps, and whether grants can be time-bounded. The current membership_roles table records granted_by but has no explicit revoke history or grant expiry.
- Confirm tenant-scoped role assignments versus global role definitions. The current roles and permissions catalogue is global while membership-role assignment is tenant-scoped.
- Define how permission changes are reviewed, versioned, and rolled back.

### 3.3 Bootstrap and administrative authority
- Define first-tenant and first-platform-administrator bootstrap, including out-of-band operator authentication, dual control if required, recovery, and immutable audit evidence.
- Define which control-plane API may create tenants, link principals, grant/revoke roles, suspend tenants, and revoke memberships.
- Runtime API, broker, worker, and ordinary tenant-administrator database roles must not receive direct authority-table write privileges. Mutations must pass through narrowly scoped functions or a separately authenticated control-plane service.
- Define delegated tenant-administrator permissions explicitly. Do not infer them from a role name or membership existence.
- Keep broker signing identity separate from authority-mutation identities. A broker must not become a generic authority administrator.

### 3.4 Audit integrity and privacy
- Define stable event schemas and reason codes for tenant/principal/membership/role/permission lifecycle changes.
- Record authenticated actor identity, actor class, tenant context where applicable, target identity, request/correlation ID, decision, and timestamp. Do not store bearer tokens, private claims, or signing material.
- Define retention, export to tamper-resistant external storage, access controls, partitioning, backup, and legal deletion/retention requirements.
- Define whether denied authorization decisions are persisted synchronously and what happens if the audit sink is unavailable. Security-sensitive mutation must fail closed if its mandatory audit record cannot be committed atomically.
- Reconcile authority_audit and authorization_decisions so events cannot be ambiguously duplicated or omitted across a multi-step control-plane operation.

### 3.5 Concurrency, revocation, and version semantics
- Keep authorization, decision-version capture, and protected database work within one transaction-bound identity context.
- Specify lock order across tenant authority state, catalogue state, membership, principal, and role rows. All mutation paths must use the same order to avoid deadlocks.
- Specify maximum acceptable revocation latency for already-issued assertions and in-flight transactions. New transactions must not inherit stale authority; in-flight transaction semantics must be explicit.
- Ensure every authorization-relevant mutation advances the correct tenant epoch or catalogue version, including principal lifecycle, membership lifecycle, role assignment, role lifecycle, permission lifecycle, and role-permission mapping.
- Treat version counters as monotonic security state. Define overflow, backup/restore, and failover behavior.

## 4. Schema-specific findings

1. **Role grant history is incomplete.** membership_roles stores a grant row and granted_by, but does not preserve a first-class revoke event or time-bounded grant. The append-only audit preserves history only if every mutation path writes a corresponding event atomically.
2. **Tenant administration is not modeled.** The prototype has a membership-provisioning permission but deliberately does not assign it. A bootstrap/control-plane mechanism is required to create the first authorized administrator safely.
3. **Identity linking is intentionally narrow.** Issuer+subject uniqueness is sound for a single external identity mapping, but account linking and issuer migration need a separately reviewed model if required.
4. **Global role catalogue semantics need confirmation.** The current catalogue version is global. This is conservative for invalidation but may cause cross-tenant contention; do not partition it without a consistency argument.
5. **Audit retention is unspecified.** Append-only triggers do not by themselves provide tamper resistance against privileged owners, protect backups, or define retention and export.
6. **Control-plane mutation functions are incomplete.** The prototype intentionally withholds direct broker/provisioning grants. Production functions must derive the acting administrator from a verified identity boundary and atomically write authority changes plus audit events.
7. **Tenant identifier policy needs a product decision.** The current text-key regex is a prototype constraint. Decide whether tenant IDs are opaque immutable IDs generated by the control plane or customer-chosen slugs; do not make display names or mutable domains identifiers.
8. **Authorization-decision storage needs an operational policy.** Define whether every allow/deny is persisted, sampled, or split between durable audit and telemetry. Decisions must remain explainable without creating an unbounded event store.

## 5. Proposed implementation sequence

1. Approve lifecycle transitions and identity-linking policy.
2. Specify platform bootstrap and control-plane administrator authority.
3. Specify membership and role grant/revocation workflows, including atomic audit requirements.
4. Specify audit retention/export and revocation-latency objectives.
5. Revise the isolated schema and adversarial SQL contracts to match those decisions.
6. Add migration-upgrade, rollback, backup/restore, lock-order, and concurrent lifecycle tests.
7. Only then produce a versioned production migration proposal on a dedicated integration branch.
8. Implement OIDC human authentication and separate workload identity adapters; broker implementation follows only after the authority repository is enforceable.
9. Integrate the broker/verifier across existing RLS and SECURITY DEFINER paths as one reviewed security change.

## 6. Explicit non-goals and release gates

- This document does not select an OIDC vendor or define unapproved invitation, SCIM, delegation, or break-glass semantics.
- It does not authorize migration of existing caller-settable aegis.tenant_id paths.
- It does not approve pgsodium as a production verifier dependency across managed PostgreSQL providers.
- It does not implement a production broker, KMS/HSM signing, administrator bootstrap, or live-database privilege attestation.
- PR #179 remains a prototype and must remain draft until separate production acceptance gates and independent security review are satisfied.

**Review conclusion:** retain the current authority model as the prototype baseline, but resolve the decisions above before writing production DDL. The next code milestone should be a revised, adversarially tested schema prototype—not a mass conversion of existing migrations.
