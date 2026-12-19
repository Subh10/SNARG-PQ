# SNARG-PQ Control Authority — Schema and Privilege Design

**Status:** design proposal for review; no production DDL or live ACL changes are made by this document.
**Target profile:** first shared-pool PostgreSQL SaaS deployment.
**Related decisions:** `FIRST_DEPLOYMENT_IDENTITY_PROFILE.md`; broker contract; tenant authority gap audit.
**Implementation boundary:** keep this authority separate from the existing experimental `aegis_authority` application schema and its caller-settable tenant-GUC policies.

## 1. Security objectives

The `snarg_control` schema is the authoritative source for tenant lifecycle, immutable principal identity, tenant membership, role assignments, and operation-level authorization. It must answer: “Is this authenticated principal active, a member of this exact active tenant, and authorized for this exact operation now?”

The database is not an authentication provider. OIDC/workload credential validation happens in the broker's trusted authentication adapters. Database rows never make an unvalidated client claim trustworthy.

Required properties:

- Default deny for unknown, inactive, suspended, expired, revoked, or ambiguous state.
- Immutable principal identity: OIDC issuer + subject for humans; workload identity URI for services/workers. Email and display name are non-authoritative attributes.
- Tenant membership is explicit and can span multiple tenants.
- Permission catalogue keys are product-owned, stable, versioned resource/action pairs. Unknown or inactive keys deny.
- Every assertion issuance performs a fresh authoritative decision; no positive authorization cache in the initial profile.
- Membership/role/permission changes and their control-plane audit record commit atomically.
- No application tenant-data runtime role can mutate the control authority.
- No tenant assertion is signed from caller-supplied subject, actor class, tenant membership, or arbitrary claims.
- The signing private key remains outside PostgreSQL.

## 2. Logical schema

All tables below are proposed for schema `snarg_control`. Use UUID primary keys for internal row identity, UTC `timestamptz` for lifecycle times, explicit foreign keys, bounded text/check constraints, and unique constraints for immutable external identity keys. Tenant-facing identifiers may be opaque UUIDs; do not derive them from email domains or customer names.

### 2.1 `tenants`

- `tenant_id uuid primary key`
- `tenant_key text unique not null` — opaque deployment/customer key, immutable after creation
- `display_name text not null` — descriptive only
- `status` — `provisioning | active | suspended | closed`
- `created_at`, `updated_at`, `created_by_principal_id`
- Optional `suspended_at`, `closed_at`, and bounded reason codes

Only an authorized control-plane provisioning workflow may create or transition tenants. Closed tenants cannot be reactivated by ordinary tenant administrators. Tenant identity and lifecycle transitions are audited.

### 2.2 `principals`

- `principal_id uuid primary key`
- `principal_kind` — `human | service | worker`
- `issuer text not null`
- `subject text not null`
- `status` — `active | suspended | revoked`
- `created_at`, `updated_at`, optional `last_authenticated_at`
- Unique `(issuer, subject)`

The issuer and subject are set only from validated authentication material or a privileged out-of-band workload enrollment. They are immutable; identity changes create a new principal and explicit migration/revocation process. Do not use mutable email addresses as the principal key.

### 2.3 `principal_attributes` (optional, non-authoritative)

- `principal_id`, `attribute_key`, `attribute_value`, `observed_at`
- Unique `(principal_id, attribute_key)`

Display name, email, IdP group hints, and similar metadata may be stored for administration but must never independently grant access. Group-to-role mapping requires an explicitly configured, reviewed synchronization policy.

### 2.4 `memberships`

- `membership_id uuid primary key`
- `tenant_id`, `principal_id`
- `status` — `active | suspended | revoked`
- `valid_from`, optional `valid_until`
- `created_at`, `created_by_principal_id`, optional `revoked_at`, `reason_code`
- Unique active relationship enforced through a stable membership identity / partial unique index strategy; historical revoked memberships remain auditable.

Authorization requires tenant status active, principal status active, membership status active, current time within validity, and a positive operation permission. Revocation is a state transition, not row deletion.

### 2.5 `permission_catalog`

- `permission_id uuid primary key`
- `resource_key text not null`, `action_key text not null`
- `catalog_version integer not null`
- `status` — `active | deprecated | retired`
- Unique `(resource_key, action_key, catalog_version)`

Permission keys are shipped and versioned by SNARG-PQ releases. They are not free-form strings supplied by a client. Retired/unknown keys deny. The release process must define compatibility and deprecation behavior.

### 2.6 `roles`, `role_permissions`, and `membership_roles`

- `roles`: stable role key, scope (tenant), status, catalogue version, descriptive metadata.
- `role_permissions`: role + permission catalogue row, explicit grant, effective version; unique pair.
- `membership_roles`: membership + role, grant/revoke lifecycle, grantor, reason, validity interval.

Multiple active roles may be assigned to a membership; effective permissions are the union of explicitly granted active permissions. The first profile has no per-user deny overrides, implicit wildcard grants, or default tenant-admin role. High-impact control-plane actions require a separate dual-control workflow; ordinary role assignment must not grant the ability to change the permission catalogue or bootstrap another global operator.

### 2.7 `authorization_decisions`

Append-only decision evidence:
- decision UUID, principal, tenant, membership, requested resource/action, actor kind
- decision (`allow | deny`), stable reason code, catalogue/policy version
- decision time, correlation/request ID, broker instance identity
- optional challenge ID and assertion key ID after issuance

Store minimal metadata only. Do not persist upstream bearer tokens, private claims, raw assertions, signing material, or unnecessary personal data. A decision row is not itself an authorization credential.

### 2.8 `control_audit_events`

Append-only control-plane events for tenant lifecycle, principal enrollment/suspension, membership changes, role grants/revocations, catalogue changes, bootstrap, and break-glass operations. Include actor, target, before/after state hashes or carefully minimized change metadata, reason, correlation ID, and timestamp. Never log secrets or raw credentials.

The event table is append-only to ordinary runtime roles, but database-local append-only controls are not tamper-proof against a superuser. Export to an independently administered append-only destination and alert on export lag/failure.

### 2.9 `operator_bootstrap_records` and `dual_control_requests`

Record out-of-band bootstrap provenance and privileged-action approvals. Bootstrap is one-time per deployment and requires a deployment operator's authenticated, independently logged action. A database flag alone must not allow an unauthenticated “first user wins” claim. Dual-control requests bind requester, approver, operation digest, expiry, and single-use decision.

## 3. PostgreSQL role model

Create roles with explicit attributes; all owner roles are `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`. Do not grant owner-role membership to runtime roles.

| Role | Login | Purpose | Must not have |
|---|---|---|---|
| `snarg_control_owner` | No | Owns schema and tables | Runtime login; membership granted to broker |
| `snarg_control_migrator` | Deployment-only | Applies reviewed migrations; may assume owner only in controlled migration pipeline | Application credentials; standing runtime access |
| `snarg_control_broker` | Workload identity mapped | Reads authorization state and writes decision/audit evidence through narrowly granted interfaces | DDL, ownership, role administration, signing-key access, tenant-data access by virtue of this role |
| `snarg_control_provisioner` | Separate control-plane identity | Provisions tenants/principals/memberships and role assignments through constrained operations | General table ownership, signing, arbitrary permission-catalogue mutation |
| `snarg_control_audit_exporter` | Separate exporter identity | Reads ordered audit records for external export | Update/delete/truncate, tenant-data access, provisioning, signing |
| `snarg_identity_verifier_owner` | No | Owns only verifier objects/trust registry where required by the verifier design | Membership granted to application or broker runtime |
| `snarg_identity_broker_runtime` | Workload identity mapped | Calls verifier/broker integration as designed; no authority DDL | Control schema ownership, arbitrary membership writes, private key material in DB |

Use schema-qualified object names, a fixed safe `search_path`, explicit grants and revokes, and no PUBLIC execution on privileged functions. Revoke schema CREATE from PUBLIC and runtime roles. Avoid SECURITY DEFINER unless a concrete privilege boundary requires it; each such function needs a dedicated NOLOGIN owner, fixed `search_path`, explicit input validation, narrow EXECUTE grants, and tests against object shadowing and privilege escalation.

The exact split between broker and provisioner database access must be finalized with the broker service topology. A broker must not receive provisioning privileges merely because it needs to read membership. Prefer narrow SQL functions or a dedicated read-only authorization interface over broad table grants. The audit exporter is independent and cannot mutate control state.

## 4. Transaction and authorization protocol

1. Validate human OIDC token or workload credential in the broker. Validate issuer, audience, signature/algorithm, key ID, time bounds, and required nonce/authentication-strength rules.
2. Resolve immutable principal by validated issuer + subject/workload URI. Reject absent, suspended, or revoked principal.
3. Receive a database challenge on the pinned PostgreSQL connection and explicit transaction.
4. Resolve requested tenant and operation from the request as untrusted selectors. Query current tenant, membership, role, and permission state in `snarg_control` using a fresh authoritative read.
5. Record allow/deny decision and audit metadata. A denied request never reaches signing.
6. Only after allow, request a signature from the external KMS/HSM service over the exact approved v1 assertion bytes. The broker cannot sign arbitrary caller claims.
7. PostgreSQL verifies and consumes the challenge/assertion in the same backend and top-level transaction as the protected operation. Commit only after protected work succeeds; otherwise rollback.
8. If identity provider, authority database, KMS/HSM, verifier, clock policy, or mandatory audit path is unavailable or ambiguous, fail closed.

Do not hold an open database transaction while making unbounded external calls. The implementation must set strict deadlines, bound pool occupancy, measure transaction duration, and define cancellation/rollback behavior. The pinned-connection protocol needs an explicit load/availability design before production use.

## 5. RLS and privilege boundary

The `snarg_control` schema is not made secure merely by enabling RLS. The broker and provisioner roles must be authenticated workload identities with least-privilege grants. A custom GUC, request header, tenant parameter, JWT claim not validated by the broker, or Rust type name is never proof of tenant identity.

Application tenant-data roles must have no access to control-plane tables or provisioning functions. Tenant-data RLS migration conversion remains a separate, coherent release gate: every affected policy and SECURITY DEFINER path must derive tenant/actor context from the verified transaction binding, not caller-settable `aegis.*` settings.

For control-plane administration, separate global provisioning permissions from tenant-scoped administrative roles. A tenant admin may manage only explicitly delegated tenant-scoped memberships/roles and cannot create global operators, alter the permission catalogue, change trust anchors, or bypass dual control.

## 6. Adversarial acceptance matrix

The schema and role implementation is not accepted until automated tests prove:

### Identity and membership
- Same subject under different issuers resolves to distinct principals.
- Duplicate issuer + subject enrollment is rejected.
- Email/display-name changes do not change principal identity or grant permissions.
- Unknown, suspended, revoked, or expired principal denies.
- Unknown, suspended, closed tenant denies.
- Missing, suspended, revoked, not-yet-valid, and expired membership denies.
- A valid member of tenant A cannot obtain a tenant B assertion by changing the requested tenant.
- Membership revocation denies the next assertion issuance; no stale positive cache.

### Authorization
- Unknown, retired, or malformed resource/action permission denies.
- Insufficient role/scope denies.
- Multiple active roles produce only the union of explicit active grants.
- Role revocation takes effect on the next decision.
- Tenant-scoped admin cannot modify global roles/catalogue or bootstrap another operator.
- Self-approval and missing dual-control approval deny for designated high-impact actions.

### Privileges and data integrity
- Runtime roles cannot CREATE in protected schemas, ALTER/DROP objects, change ownership, create roles, SET ROLE to owners, or read private signing material.
- Broker cannot provision principals/memberships or alter the permission catalogue.
- Provisioner cannot read signing keys or invoke arbitrary-claims signing.
- Audit exporter cannot mutate source audit records or change control state.
- PUBLIC and unrelated application roles have no EXECUTE on privileged functions and no table privileges.
- Role memberships, default privileges, function owners, RLS flags, and effective ACLs are checked from PostgreSQL catalogs on the exact migration candidate.
- SECURITY DEFINER functions resist search_path/object-shadowing attacks and have only required grants.
- Concurrent grant/revoke and authorization decisions have defined transaction isolation and race semantics; revocation must not be bypassed by a stale snapshot.
- Audit event and authority mutation commit atomically; rollback leaves neither partial state nor phantom allow.

### Operations and recovery
- Database, IdP, KMS/HSM, clock, or audit-export outage fails closed according to the documented profile.
- Bootstrap is one-time, operator-authenticated, auditable, and cannot be claimed by the first public registrant.
- Backup/restore preserves tenant, principal, membership, role, and audit consistency.
- External audit export is ordered/idempotent and alerts on lag, gaps, or tampering.
- Pooler transaction pinning, cancellation, rollback, reconnect, concurrency, and connection reuse do not leak identity.

## 7. Decisions still required before DDL

1. Select exact PostgreSQL versions/providers and whether the control authority shares a database with tenant data or uses a separate control-plane database. Default recommendation: separate database boundary where operationally feasible; otherwise separate schema, credentials, network path, and backup/restore controls.
2. Choose the broker's database access pattern: constrained stored procedures versus a read-only membership query interface plus narrowly scoped mutation functions.
3. Define tenant provisioning/invitation, SCIM, IdP group mapping, operator enrollment, suspension, closure, and data-retention semantics.
4. Define transaction isolation and revocation race policy for decisions concurrent with membership changes.
5. Select external audit destination, exporter ordering/checkpoint model, and outage policy.
6. Select KMS/HSM service, key rotation and emergency revocation procedures.
7. Decide which operations require dual control and how approvers are independently authenticated.
8. Define schema versioning and permission-catalogue compatibility across rolling application releases.

## 8. Explicit non-goals and release status

This is a logical schema and privilege design, not executable migration SQL. It deliberately does not add tables to the current application schema, alter existing RLS policies, change database roles, or convert any of the 14 existing migrations.

No production readiness claim follows from this design. Implementation requires a reviewed DDL PR, disposable PostgreSQL integration tests, catalog-level privilege assertions, live ACL attestation in each supported deployment profile, broker authentication/authorization tests, provider compatibility evidence, and independent PostgreSQL security review.
