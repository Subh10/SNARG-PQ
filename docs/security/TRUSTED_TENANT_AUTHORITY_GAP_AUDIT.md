# Trusted Tenant Authority — Repository Gap Audit

**Audit ref:** PR #175 integration-candidate tree at `3094bdeedb1acdacf5fa1a484f348a72698c349c`.
**Purpose:** identify the actual prerequisites for implementing the production identity broker described in `PRODUCTION_IDENTITY_BROKER_CONTRACT.md`.
**Scope:** all 14 SQL migration files under `experiments/rustls-hybrid-tls13/migrations/postgresql/`, plus the six PostgreSQL repository modules and the in-memory agent registry listed below. This is a targeted audit, not a repository-wide exhaustive security review.

## Findings

### 1. No authoritative tenant-membership source in the inspected schema

The 14 inspected PostgreSQL migrations do not define a tenant, principal, organization-membership, tenant-membership, or membership-role authority model. They define agent authority, execution, workload identity, verifier profiles, orchestration audit, connector dispatch, approvals, and outbox state. Consequently, the current inspected schema cannot answer the broker's essential question: does this authenticated immutable principal belong to the requested active tenant, and is it authorized for the requested operation?

This does not prove that no external identity provider or membership service exists elsewhere in a deployment. No such production integration was evidenced by the inspected repository paths.

### 2. Caller-settable tenant GUC remains in ten migrations

The exact scan found `aegis.tenant_id` references in these ten of fourteen migration files:

- `0003_tenant_row_level_security.sql`
- `0004_provider_attempt_ledger.sql`
- `0005_workload_identity_registry.sql`
- `0006_workload_verifier_profiles.sql`
- `0008_verifier_profile_version_reservations.sql`
- `0009_agent_model_policy_registry.sql`
- `0011_orchestration_audit_persistence.sql`
- `0012_connector_dispatch_idempotency_revocation.sql`
- `0013_durable_connector_approvals.sql`
- `0014_connector_dispatch_outbox_leases.sql`

These policies and SECURITY DEFINER routines read `current_setting('aegis.tenant_id', true)`. Application code can currently establish the transaction-local value using `set_config`. Transaction-local scope prevents session leakage; it does not authenticate the value or prove tenant membership.

### 3. Six repository modules still establish tenant context with set_config

Direct tenant-context setters were found in:

- `src/postgres_agent_repository.rs`
- `src/postgres_execution_repository.rs`
- `src/postgres_verifier_profile_lifecycle.rs`
- `src/postgres_verifier_profile_repository.rs`
- `src/postgres_workload_lifecycle.rs`
- `src/workload_identity_repository.rs`

Several modules use crate-private constructors such as `from_verified_context` or `from_verified_server_context`. These constructors restrict external construction but do not authenticate credentials, query tenant membership, or prove the correctness of the caller's authorization decision. The trust boundary is a documented assumption, not an implemented broker.

### 4. Existing agent registry is explicitly test-only

`src/agent_registry.rs` identifies itself as an in-memory executable contract and not production identity, credential, policy, or persistence code. Its `Principal` carries a tenant ID and subject ID directly; it does not validate an external credential or resolve tenant membership. It must not be reused as a production identity authority.

### 5. PostgreSQL proof of concept is not the missing broker

PR #179 demonstrates transaction-bound assertion verification in an isolated PostgreSQL 16 harness. It does not implement upstream human/service/worker authentication, authoritative membership lookup, operation authorization, KMS/HSM signing, or the production application integration needed to create the assertion safely.

## Approved first-deployment authority decision

The first supported shared-pool SaaS profile will use a **SNARG-PQ-owned PostgreSQL tenant and membership authority**, while an external OIDC-compatible identity provider is used to authenticate human identities.

This separates authentication from authorization:

- The identity provider establishes the authenticated identity. The stable principal key is the validated issuer + immutable subject pair; email and display name are attributes only.
- SNARG-PQ's own protected control-plane tables are authoritative for tenant lifecycle, principal linkage, tenant membership, membership state, roles/scopes, and operation-level permissions.
- A tenant ID requested by a client is only a selector. It never proves membership or grants access.
- An authenticated platform-administrator workflow provisions tenants and memberships. Runtime application roles cannot directly create or modify authority records.
- The broker validates the OIDC credential, resolves the immutable principal in SNARG-PQ's authority store, checks active tenant membership and requested operation permissions, and only then requests/signs the short-lived transaction-bound assertion.
- OIDC group claims are not authoritative membership by default. A later, explicitly configured and audited SCIM or IdP group synchronization adapter may provision/update SNARG-PQ membership records; the local authority remains the enforcement source.
- Service and worker identities require separately defined workload-authentication adapters and explicit SNARG-PQ principal/membership records. They must not be treated as human OIDC users.
- If authentication or the authoritative membership store is unavailable, new assertions fail closed. Existing assertions remain bounded by their short lifetime and current database transaction; no offline membership fallback is permitted.

This is an architecture decision for the first deployment profile, not evidence that the authority schema or provisioning workflow has already been implemented. It does not choose a specific OIDC vendor or imply provider integration is complete.

## Required implementation sequence

1. Design a versioned SNARG-PQ tenant/principal/membership authority schema and its lifecycle, ownership, audit, and provisioning semantics, consistent with the approved decision above.
2. Define immutable principal keys as issuer + subject (or a workload identity URI), actor classes, active/suspended states, tenant lifecycle, membership roles/scopes, and operation-level permissions. Email/display names are not keys.
3. Implement a server-side authentication adapter that validates credentials against the selected identity provider. Do not accept caller-supplied identity claims as verified.
4. Implement a membership/authorization repository that reads the authoritative SNARG-PQ source and denies inactive tenants, suspended principals, missing/revoked membership, and insufficient operation scope.
5. Implement the broker only after steps 1–4 exist. Bind the authorization decision to the database challenge and signed assertion; keep the signing key in KMS/HSM.
6. Integrate the transaction-bound verifier into the existing RLS and SECURITY DEFINER paths, replacing the caller-settable GUC trust model across the ten migrations and six repositories as a coherent migration.
7. Add non-owner/non-superuser runtime tests, negative cross-tenant tests, revocation tests, concurrency/pooler tests, and independent PostgreSQL review.

## Decisions that must not be guessed

- Do not invent additional tenant-membership semantics such as invitation expiry, delegated administration, SCIM conflict resolution, or emergency break-glass until their ownership and audit behavior are specified.
- Do not use a tenant ID embedded in an unverified JWT, request header, environment variable, model output, or SQL GUC as membership proof.
- Do not use the in-memory test registry as the source of production identity.
- Do not mass-edit migrations before the authority schema, broker, membership lifecycle, verifier provider, and trust-boundary semantics are implemented and tested.
- Do not call tenant isolation production-ready based on the PR #179 prototype or successful CI alone.

**Audit conclusion:** the first-deployment authority choice is now recorded: OIDC authenticates; SNARG-PQ's protected PostgreSQL control plane authorizes tenant membership and operations. The immediate implementation task is to design and review that authority schema and its provisioning lifecycle. The existing caller-settable tenant-context path remains a release blocker.
