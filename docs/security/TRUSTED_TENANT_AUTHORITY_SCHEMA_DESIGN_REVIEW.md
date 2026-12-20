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

## 7. Proposed role-grant lifecycle contract (design proposal)

This section narrows the role-grant gap into a testable contract. It is a proposal for review, not an authorization to change production DDL or to assume an approval policy.

### 7.1 Separate immutable grant episodes from current authority

- Treat each grant as a distinct episode with a stable grant identifier. A later re-grant creates a new episode; it never edits or resurrects a previously revoked grant.
- Preserve the granting actor as a verified principal reference (and actor class), not an arbitrary caller-supplied display string. Preserve the request/correlation identifier and grant timestamp.
- Represent revocation as a separate immutable event referencing the grant episode. Record the verified revoking actor, reason code, request/correlation identifier, and effective timestamp.
- Derive current effective authority from the grant episode and its revocation state, plus any approved validity window and the current membership/role/permission lifecycle. Do not treat the presence of a historical grant as proof of current authority.
- If a mutable current-state projection is retained for query efficiency, it must be transactionally maintained from the immutable grant/revoke records and periodically reconcilable. The event records remain authoritative.

### 7.2 Required invariants

1. A grant episode belongs to exactly one tenant-scoped membership and one role; neither association can be reassigned after creation.
2. A grant can be revoked at most once. Duplicate revocation requests are idempotent only when they resolve to the same grant and compatible request identity; conflicting repeats must return a deterministic conflict.
3. A revoked grant episode is terminal. Re-granting requires a new grant identifier and a new audit event.
4. No grant is effective before its effective timestamp or after its optional expiry. Expiry is evaluated by the authorization predicate, not by relying on a background job to revoke access.
5. Grant and revoke records, the current authority projection (if any), the tenant authorization epoch, and the mandatory audit event commit or roll back atomically.
6. Every grant/revoke mutation uses the documented lock order and advances the affected tenant authorization epoch exactly once per committed logical mutation.
7. A grant cannot outlive its membership, principal, tenant, role, or permission eligibility. Suspension/revocation of any parent authority must deny access immediately under the agreed in-flight transaction semantics.
8. The broker, ordinary application runtime, and provisioning runtime cannot write grant/revoke records directly. Mutations pass through narrowly scoped control-plane functions that derive the actor from the verified transaction-bound identity.
9. Audit records contain actor, target grant, tenant, action, reason, timestamp, and correlation identifier, but never bearer tokens, private claims, or key material.

### 7.3 Decisions still requiring product/security approval

- Whether grants are time-bounded by default or only when explicitly requested.
- Whether privileged role grants require dual approval, and which role classes are considered privileged.
- Whether tenant administrators may grant/revoke all tenant roles or only a constrained subset.
- Whether grant expiry is allowed to be extended in place (recommended: no; create a new grant episode to preserve history).
- Whether the system needs scheduled future grants, emergency revocation, or delegated administration in the first release.
- The retention, export, and tamper-evidence requirements for grant/revoke events.

### 7.4 Acceptance tests before schema promotion

- Grant, revoke, and re-grant produce three distinguishable lifecycle facts; the revoked episode remains immutable.
- Concurrent duplicate grants cannot create two effective grants for the same membership/role under the chosen uniqueness policy.
- Concurrent revocations serialize; only one logical revocation event is committed.
- Expired and not-yet-effective grants deny authorization even when no scheduler has run.
- Membership, principal, tenant, role, and permission revocation each invalidate a previously effective grant.
- An audit-write failure rolls back the corresponding grant/revoke mutation and epoch update.
- Unauthorized runtime roles cannot read sensitive grant history or mutate any grant state outside explicitly approved read paths.
- Cross-tenant grant reassignment and replay of a grant/revoke request are rejected.

## 8. Provisional product-policy baseline

The following defaults are accepted as the prototype's initial product-policy baseline. This is product direction for design and test work, **not independent security approval or production authorization**. Dual-control, delegated administration, emergency access, and audit requirements must still be threat-modeled and independently reviewed.

| Policy area | Provisional default | Required enforcement |
|---|---|---|
| Re-grant after revocation | Create a new grant episode; never reactivate a revoked grant | Immutable grant and revocation history; no UPDATE path that changes a revoked episode |
| Grant expiry | Expiry cannot be extended in place | A changed validity period requires a new grant episode and audit event |
| Privileged roles | Require dual approval | Two distinct verified human approvers; requester cannot approve their own request; approval bound to the exact tenant, membership, role, validity window, and request digest |
| Tenant-admin delegation | Only explicitly delegated role keys may be granted or revoked | Server-side delegation policy; no wildcard or implicit privilege inheritance |
| Emergency revocation | Immediate revocation through a narrowly scoped, strongly authenticated control-plane path | Atomic audit event, reason code, correlation ID, tenant epoch advancement, alerting, and post-event review; emergency path cannot grant privileges |
| Audit failure | Fail closed for authority mutations | Grant/revoke and mandatory audit record commit atomically or both roll back |

### 8.1 Additional guardrails for dual approval

- The two approvers must be distinct immutable principals, both authenticated through the approved human identity adapter.
- Approval must be scoped to one exact grant request; changing the target, role, tenant, expiry, or delegation context invalidates prior approvals.
- Approval records are single-use and expire after a short, explicitly configured interval.
- The control plane must enforce separation of duties; database callers cannot manufacture approval rows or impersonate an approver.
- Define a separately audited recovery procedure for loss of both approvers. Recovery must not silently downgrade the dual-control rule.

### 8.2 Prototype implementation order

1. Model grant requests and two-person approvals as separate immutable records.
2. Add immutable grant episodes and append-only revocation events with verified actor references.
3. Add narrow SECURITY DEFINER grant/revoke functions that derive the actor from the transaction-bound identity and enforce delegation/approval policy.
4. Make authorization evaluate grant effective time, expiry, revocation, membership/principal/tenant status, and current role/permission status.
5. Add adversarial tests for self-approval, same-principal dual approval, altered-request replay, expired approval, duplicate grant/revoke races, emergency revoke, and audit failure atomicity.
6. Preserve the existing membership-role prototype path only as a clearly marked compatibility fixture until all consumers and runtime tests migrate to the grant-episode model.

No production migration should be generated until this prototype passes PostgreSQL runtime tests and receives independent review.


### 8.3 Transaction-bound implementation constraints

The transaction bridge now provides a verified-identity pattern for membership provisioning: it reads the verifier-owned binding for the current backend and top-level transaction, derives the actor and tenant from that binding, and commits the authority mutation with its audit event. Role grant/revoke work must use the same boundary; caller-supplied actor strings are not acceptable evidence.

Before implementing grant/revoke functions, preserve and test this lock order:

1. Lock the active tenant row.
2. Lock the actor principal row and target membership row in a deterministic order (ascending immutable principal/membership identifiers when more than one is involved).
3. Lock the target role row and any approval/request rows in a deterministic order.
4. Lock the tenant authorization-epoch row and global catalogue-version row.
5. Evaluate delegation and approval policy against the locked state.
6. Append the immutable grant/revocation facts and mandatory audit event; let the same transaction advance the authorization epoch.

The exact order must be shared by grant, revoke, membership lifecycle, role lifecycle, and permission-catalogue mutation paths. If any path needs a different order, document and test the cycle before merging it. Lock timeouts and serialization/deadlock retries must be bounded and must never convert a failed authorization into an allow.

Current implementation boundary:
- `tenant_authority_transaction_bridge.sql` has transaction-bound actor derivation and atomic membership provisioning, but no grant/revoke control-plane functions.
- `membership_roles` is still a mutable compatibility fixture; its `granted_by` text field is not a verified actor reference.
- The schema prototype's authorization predicate still reads `membership_roles`; it must not be switched to grant episodes until grant/revoke functions, audit coupling, epoch behavior, and adversarial tests land together.
- Dual approval is the provisional policy for privileged role grants, but no production approval workflow exists yet.

Required concurrency tests include two simultaneous grants for the same membership/role, two simultaneous revocations of one grant, grant racing membership suspension/revocation, role/permission retirement racing grant creation, and audit failure during both grant and revoke. Assert exactly one effective grant/revocation event where appropriate, no stale authorization epoch, and no partial mutation after rollback.

### 8.4 Fail-closed prerequisite for grant/revoke implementation

The current prototype does not yet contain the data needed to enforce the accepted role-delegation and dual-approval policy. In particular, a global role row and a generic `tenant.memberships/provision` permission do not answer which tenant administrator may grant which role, whether the target role is privileged, or which two distinct principals approved the exact request. A function that accepts a role ID and checks only a broad administrator permission would therefore create an unsafe privilege-escalation path.

Implementation must remain blocked until the isolated prototype adds and tests all of the following together:

1. **Explicit delegation relation:** a tenant-scoped, immutable or versioned policy relation that maps the acting membership/role to the exact role keys it may grant and revoke. No wildcard delegation. A role is non-delegable unless an explicit policy row allows it.
2. **Role sensitivity classification:** every role is treated as privileged by default. A lower-risk classification must be explicit, reviewed, and versioned; role names or permission contents are not a substitute for classification.
3. **Immutable request/approval records:** bind tenant, target membership, role, validity window, requester, request digest, expiry, and two distinct verified human approvers. The requester cannot approve. Any changed request creates a new digest and invalidates prior approvals.
4. **Verified actor provenance:** requester and approvers are resolved from the verifier-owned transaction binding; no caller-supplied issuer, subject, actor label, or `granted_by`/ `revoked_by` string is trusted.
5. **Atomic mutation path:** the grant episode or revocation event, approval consumption, audit event, and tenant authorization-epoch advancement commit or roll back as one transaction. The function must use the shared lock order in section 8.3.
6. **Authorization cutover:** the authorization predicate must evaluate only effective, unrevoked grant episodes after the grant/revoke contract tests pass. Until then, the legacy `membership_roles` table remains test-fixture-only and must not be exposed as a production authorization source.

Required negative tests include an administrator attempting to grant an undelegated role, a non-privileged role being misclassified by omission, requester self-approval, two approval records for the same principal, approval for a modified request, expired approval, cross-tenant delegation reuse, and attempts by broker/provisioning runtime roles to call the mutation functions or write approval/grant tables directly.

**Decision:** do not add grant/revoke SECURITY DEFINER functions in this change. The missing delegation and approval relations are security policy, not implementation detail. First add the explicit policy schema and adversarial contracts; only then implement transaction-bound grant/revoke functions against that schema. This keeps the prototype fail-closed rather than creating a broad role-administration capability by assumption.


### 8.5 Authorization cutover gate — role-grant episodes are not yet authoritative

The role-grant lifecycle prototype now contains explicit role classification, tenant-scoped delegation and revocation records, immutable grant requests and approvals, grant episodes, and grant-revocation records. The PostgreSQL contracts currently validate important append-only, separation-of-duties, verifier-provenance, and runtime-ACL boundaries. These additions do **not** complete the authorization cutover.

The current `snarg_control.authorize_operation` predicate still joins `snarg_control.membership_roles`. It does not consult `role_grant_episodes` or exclude rows present in `role_grant_revocations`. Consequently, the new grant history is not yet the effective source of authorization, and a revocation recorded only in the new history is not proven to remove an operation's permission. Treating the lifecycle-table tests as proof of effective revocation would be incorrect.

The next implementation slice must:

1. Add a test-only effective-grant authorization predicate that joins tenant, active principal, active membership, active role, active permission, and a matching grant episode whose `not_before` has arrived and whose `expires_at` is null or in the future; exclude any episode with a revocation record.
2. Add tenant-epoch advancement for grant-episode insertion and revocation insertion, in the same transaction as their audit facts. Verify the global catalogue version continues to cover role and permission retirement.
3. Prove allow-before-revocation and deny-after-revocation, future-dated grants, expired grants, suspended/revoked memberships, inactive roles/permissions, cross-tenant isolation, and audit-failure rollback in PostgreSQL contracts.
4. Prove concurrent grant/revoke and authorization-version behavior using the lock order in section 8.3.
5. Only after those tests pass, replace the legacy predicate in the isolated prototype and update every dependent contract/fixture. Do not leave an implicit OR/fallback to `membership_roles` in the effective authorization path.

Until the complete cutover contract passes, `membership_roles` remains a legacy test fixture, the new grant episodes remain non-authoritative history, and no production migration or application authorization integration is approved. No SECURITY DEFINER grant/revoke mutation API should be exposed before verified actor provenance, approval consumption, immutable audit, epoch updates, and rollback behavior are atomic and tested.

**Current gate status:** schema and ACL foundations are present and their latest PR checks pass; effective authorization cutover and atomic grant/revoke operations remain unimplemented and unaccepted.
