# PostgreSQL migration privilege and tenant-identity audit

**Status:** Static migration review; not a live-database privilege attestation.  
**Reviewed ref:** integration candidate `3094bdeedb1acdacf5fa1a484f348a72698c349c` (PR #175 base for this prototype)  
**Purpose:** Record release-blocking tenant-identity findings and define the evidence required before production migration conversion.

## Executive finding

The existing PostgreSQL migration set does not establish a trusted tenant identity boundary. Multiple row-level security (RLS) policies and privileged routines derive tenant context from `current_setting('aegis.tenant_id', true)`. A database caller able to execute SQL can set an arbitrary custom two-part configuration parameter. Therefore, the value is context supplied by the caller, not proof of an authenticated tenant.

This is a production release blocker for shared multi-tenant PostgreSQL deployments. `FORCE ROW LEVEL SECURITY` does not repair an untrusted policy predicate. A fixed function `search_path` does not authenticate tenant context.

## Scope and method

Reviewed all 14 migration files under `experiments/rustls-hybrid-tls13/migrations/postgresql/` on the reviewed ref:

- `0001_agent_authority.sql`
- `0002_durable_tool_execution.sql`
- `0003_tenant_row_level_security.sql`
- `0004_provider_attempt_ledger.sql`
- `0005_workload_identity_registry.sql`
- `0006_workload_verifier_profiles.sql`
- `0007_verifier_profile_immutable_lifecycle.sql`
- `0008_verifier_profile_version_reservations.sql`
- `0009_agent_model_policy_registry.sql`
- `0010_workload_certificate_identity_immutable.sql`
- `0011_orchestration_audit_persistence.sql`
- `0012_connector_dispatch_idempotency_revocation.sql`
- `0013_durable_connector_approvals.sql`
- `0014_connector_dispatch_outbox_leases.sql`

This was a source-level review of tenant-context references, RLS policy creation, SECURITY DEFINER declarations, search paths, explicit grants/revokes and owner changes. It did not connect to a production database or enumerate effective runtime ACLs, role memberships, default privileges, extension owners, or deployed object owners.

## Findings

### 1. Caller-controlled tenant context in RLS

The following migrations create RLS policies whose `USING` and/or `WITH CHECK` tenant predicate reads the caller-settable GUC `aegis.tenant_id`:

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

The policies commonly enable and FORCE RLS. That is useful against table-owner bypass, but the policy expression itself remains attacker-controlled if an untrusted runtime principal can set the GUC. The existing PostgreSQL smoke test that switches this GUC demonstrates policy filtering, not authenticated tenant isolation.

Migrations 0001, 0002, 0007 and 0010 did not contain matches for the specific RLS/GUC/SECURITY DEFINER/ACL patterns searched in this review. This statement is not a claim that those migrations have no security-sensitive behavior.

### 2. SECURITY DEFINER inventory

Twelve SECURITY DEFINER functions were identified:

| Migration | Routine | Tenant context / notes |
|---|---|---|
| 0008 | `reserve_workload_verifier_profile_version` | Reads `aegis.tenant_id` and `aegis.actor_subject_id`; fixed search_path; dedicated NOLOGIN owner role assigned. |
| 0008 | `consume_verifier_profile_reservation` | Trigger routine; fixed search_path; dedicated NOLOGIN owner role assigned. |
| 0011 | `append_orchestration_audit_event` | Reads `aegis.tenant_id`; fixed search_path. |
| 0012 | `revoke_connector_dispatch_scope` | Reads `aegis.tenant_id`; fixed search_path. |
| 0012 | `record_connector_dispatch_intent` | Reads `aegis.tenant_id`; fixed search_path. |
| 0013 | `create_connector_approval_request` | Checks caller-settable tenant GUC against supplied tenant; fixed search_path. |
| 0013 | `record_connector_approval_decision` | Checks caller-settable tenant GUC against supplied tenant; fixed search_path. |
| 0013 | `record_approved_connector_dispatch_intent` | Checks caller-settable tenant GUC against supplied tenant; fixed search_path. |
| 0014 | `enqueue_approved_connector_dispatch` | Checks caller-settable tenant GUC against supplied tenant; fixed search_path. |
| 0014 | `claim_connector_dispatch_outbox` | Checks caller-settable tenant GUC against supplied tenant; fixed search_path. |
| 0014 | `complete_connector_dispatch_outbox` | Checks caller-settable tenant GUC against supplied tenant; fixed search_path. |
| 0014 | `retry_connector_dispatch_outbox` | Checks caller-settable tenant GUC against supplied tenant; fixed search_path. |

All 12 specify a fixed `search_path` beginning with `pg_catalog` and `aegis_authority`. This mitigates some object-shadowing risks, but does not establish tenant or actor authenticity.

### 3. Ownership and explicit ACL observations

- Migration 0008 creates `aegis_verifier_profile_allocator_owner` as NOLOGIN, NOSUPERUSER and NOBYPASSRLS; assigns three reservation tables and both SECURITY DEFINER routines to it; grants it schema USAGE/CREATE and then revokes schema CREATE. This is a positive, explicit ownership pattern, but the role membership and effective privileges in the deployed database still require verification.
- Migrations 0011–0014 explicitly revoke PUBLIC execution on their SECURITY DEFINER routines (one in 0011, two in 0012, three in 0013, four in 0014).
- Migration 0008 explicitly revokes PUBLIC execution on `reserve_workload_verifier_profile_version`. The other SECURITY DEFINER routine there is a trigger function; its effective ACL should still be included in the deployment audit.
- The source-level review did not find an explicit dedicated-owner assignment for the SECURITY DEFINER routines in migrations 0011–0014. Their actual owners depend on the role applying the migrations and any subsequent ownership changes. This must be checked in each target environment.
- No `ALTER DEFAULT PRIVILEGES` statement was found in the reviewed migration set. Effective default privileges may nevertheless be configured outside these files.
- This source review cannot establish effective schema/table/function grants, role membership, `BYPASSRLS`, superuser status, object ownership, or whether production roles can SET ROLE. These require catalog queries against the actual database.

### 4. Required live-database privilege attestation

Before production approval, capture and review (under an appropriately privileged read-only audit identity):

- `pg_roles`: login, superuser, inherit, create-role, create-database, replication and BYPASSRLS flags.
- `pg_auth_members`: all direct and transitive role memberships and SET ROLE paths.
- `pg_namespace`, `pg_class`, `pg_proc`: owners, schema ACLs, table ACLs, function ACLs, SECURITY DEFINER flags, function configuration/search_path.
- `pg_policies`, `pg_class.relrowsecurity`, `pg_class.relforcerowsecurity`: every policy and RLS/forced-RLS state.
- `pg_default_acl`: global and schema-specific default privileges.
- Extension versions, schemas, owners and function ACLs, including the selected signature-verification extension.
- Migration executor role and the actual owners of all SECURITY DEFINER routines and protected tables.

The audit must prove that no runtime principal can obtain owner, superuser, BYPASSRLS or unauthorized SET ROLE capability, and that privileged functions have narrowly scoped execution rights and safe ownership.

## Required remediation direction

The approved architecture direction is to retain shared SaaS connection pooling while replacing GUC-as-authority with a trusted broker-signed identity assertion:

1. Authenticate the human, service or worker and authorize tenant membership before database access.
2. Bind a short-lived signed assertion to tenant, subject, actor type, issuer, audience, key identifier, issue/expiry times and a one-time challenge.
3. Verify the signature inside a trusted database boundary using public verification material only; keep signing keys outside PostgreSQL and unavailable to SQL callers.
4. Bind challenge and verified identity to the same backend and top-level transaction; consume the challenge atomically and fail closed.
5. Derive every RLS tenant predicate and privileged routine's actor/tenant context from the verified binding, never from request parameters or a caller-settable GUC.
6. Ensure the pool pins a backend for the full transaction and clears transaction-bound identity on commit, rollback, cancellation and connection reuse.
7. Convert all affected policies and SECURITY DEFINER routines together, with least-privilege ownership, explicit ACLs and a reviewed migration/rollback strategy.

The pgsodium-based prototype in PR #179 is experimental evidence for one verifier API and transaction-binding approach only. It does not convert the production migrations, prove compatibility with all managed PostgreSQL providers, or constitute independent security assurance. The production cryptographic primitive and extension support matrix remain decision gates.

## Mandatory acceptance tests

- Two independent tenant runtime principals cannot read or mutate each other's rows.
- Changing legacy `aegis.tenant_id` and actor GUCs cannot alter effective identity.
- Forged, malformed, expired, future-issued, wrong-audience, unknown-issuer, unknown-key, revoked-key and tampered assertions fail closed.
- Challenges cannot be replayed across backends, transactions or concurrent sessions; duplicate consumption fails.
- Commit, rollback, cancellation and pool reuse cannot leak tenant or actor context.
- Runtime principals cannot read or mutate identity registry, challenge or binding tables, alter privileged functions, change ownership, create escalation roles, or SET ROLE to protected owners.
- SECURITY DEFINER search_path/object resolution, owner role memberships, function ACLs and RLS behavior are tested adversarially.
- Actual PgBouncer mode and supported managed PostgreSQL providers are exercised, not inferred from direct-connection tests.
- The complete converted migration set passes cross-tenant read/write/approval/revocation/enqueue/claim/completion tests on the exact candidate SHA.
- An independent PostgreSQL security reviewer examines the design, migration diff and test evidence before promotion.

## Release decision

**Not approved for production shared-tenant use.** The current migration policies still rely on caller-settable tenant context. Keep the prototype and migration conversion separate until the trusted identity design passes the full adversarial matrix, live privilege attestation, provider compatibility review and independent security review.


### 5. Application-side tenant context call sites

The Rust integration candidate contains six explicit tenant-context setter locations in these PostgreSQL repository modules:

- `experiments/rustls-hybrid-tls13/src/postgres_agent_repository.rs`
- `experiments/rustls-hybrid-tls13/src/postgres_execution_repository.rs`
- `experiments/rustls-hybrid-tls13/src/postgres_verifier_profile_lifecycle.rs`
- `experiments/rustls-hybrid-tls13/src/postgres_verifier_profile_repository.rs`
- `experiments/rustls-hybrid-tls13/src/postgres_workload_lifecycle.rs`
- `experiments/rustls-hybrid-tls13/src/workload_identity_repository.rs`

These paths set `aegis.tenant_id` and, in several modules, `aegis.actor_subject_id` using transaction-local `set_config(..., true)`. Transaction-local scope prevents accidental session persistence, but does not authenticate the supplied value. The repository context types and method parameters must be traced to a real authenticated principal and tenant-membership decision; a Rust type name such as `VerifiedTenantContext` is not proof unless its constructor is reachable only from a verified authentication boundary.

The current isolated prototype in PR #179 verifies a broker-style signed assertion in PostgreSQL, but its Python harness generates the signing key and assertions locally for disposable CI. A production broker that authenticates the caller, verifies tenant membership, maps the authenticated actor to the authorized tenant, and signs claims is not implemented. Consequently, the prototype cannot yet be wired into these six repository paths as a production identity source.

The static source audit does not establish deployed runtime credentials, effective role memberships, or production provider behavior. These remain explicit acceptance gates.
