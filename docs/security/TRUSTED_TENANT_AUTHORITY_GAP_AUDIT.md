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

## Required implementation sequence

1. Identify and document the authoritative identity provider and membership source for the first supported deployment profile. If no such source exists, design a versioned tenant/principal/membership authority with lifecycle, ownership, audit, and provisioning semantics before writing a signing endpoint.
2. Define immutable principal keys as issuer + subject (or a workload identity URI), actor classes, active/suspended states, tenant lifecycle, membership roles/scopes, and operation-level permissions. Email/display names are not keys.
3. Implement a server-side authentication adapter that validates credentials against the selected identity provider. Do not accept caller-supplied identity claims as verified.
4. Implement a membership/authorization repository that reads the authoritative source and denies inactive tenants, suspended principals, missing/revoked membership, and insufficient operation scope.
5. Implement the broker only after steps 1–4 exist. Bind the authorization decision to the database challenge and signed assertion; keep the signing key in KMS/HSM.
6. Integrate the transaction-bound verifier into the existing RLS and SECURITY DEFINER paths, replacing the caller-settable GUC trust model across the ten migrations and six repositories as a coherent migration.
7. Add non-owner/non-superuser runtime tests, negative cross-tenant tests, revocation tests, concurrency/pooler tests, and independent PostgreSQL review.

## Decisions that must not be guessed

- Do not invent a tenant-membership schema without deciding who provisions tenants and memberships, how invitations/SCIM/IdP group mapping work, how role changes propagate, and who is authoritative during IdP outages.
- Do not use a tenant ID embedded in an unverified JWT, request header, environment variable, model output, or SQL GUC as membership proof.
- Do not use the in-memory test registry as the source of production identity.
- Do not mass-edit migrations before the broker, membership authority, verifier provider, and trust-boundary semantics are agreed and tested.
- Do not call tenant isolation production-ready based on the PR #179 prototype or successful CI alone.

**Audit conclusion:** the immediate blocker is not cryptographic signing. It is the absence of an evidenced authoritative tenant-membership/authorization source and the still-untrusted tenant-context path. The next implementation decision must select the identity and membership authority for the first supported deployment profile.