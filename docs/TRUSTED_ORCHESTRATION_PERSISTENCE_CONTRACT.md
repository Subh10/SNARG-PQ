# Trusted PostgreSQL orchestration persistence contract

**Migration:** `0016_trusted_orchestration_persistence.sql`  
**Status:** implementation foundation; CI and operational integration required  
**Tenant boundary:** `aegis_authority.current_tenant_id()`, backed by authenticated PostgreSQL `session_user`

## Scope

Migration 0016 adds four tenant-scoped persistence tables:

- `orchestration_workflows`: immutable workflow-version payloads with a draft → active → disabled lifecycle. Persisted definitions must remain dry-run-only and declare execution disabled.
- `orchestration_audit_events`: ordered durable event records with tenant/workflow-scoped idempotency keys and a database-authenticated actor role.
- `orchestration_approval_requests`: approval requests bound to an active workflow version and a step explicitly marked as requiring human approval.
- `orchestration_approval_decisions`: one immutable terminal decision per request, attributable to a different authenticated PostgreSQL login.

All four tables enable and FORCE row-level security. Both policy predicates use the trusted session-identity resolver. Runtime privileges are limited to the required reads/inserts and the workflow status transition. Audit, request, and decision evidence is append-only.

## Security invariants

1. A caller-set custom GUC is never used to select a tenant.
2. Tenant identity is resolved from `session_user`; `SET ROLE snarg_tenant_runtime` does not replace that identity.
3. Unmapped or disabled database identities fail closed through the existing resolver.
4. A workflow version is created as a draft and its payload cannot be changed after insertion.
5. A persisted workflow cannot enable execution; this migration stores planning and approval evidence only.
6. Audit events and approval requests/decisions cannot be updated or deleted by runtime identities.
7. Audit and approval idempotency keys are unique within the tenant's relevant workflow/request scope.
8. A requester cannot approve or reject their own request; a distinct database login mapped to the same tenant is required.

## Explicit non-goals

This migration does **not** add a workflow executor, connector invocation, durable worker/lease scheduler, approval expiry/revocation API, notification routing, external tamper-evident audit sink, or autonomous response. The Rust orchestration and approval modules remain in-memory reference implementations until a repository adapter and transaction-boundary integration are implemented and tested. A database approval record is evidence of a decision, not authorization to execute an action.

## Deployment requirements

Apply through privileged deployment automation after migrations 0001–0015. The migration requires a deployment role able to create tables, triggers, policies, and grants. The application must connect with a tenant-specific PostgreSQL LOGIN identity, then may assume the shared `snarg_tenant_runtime` role. Pool keys must preserve tenant identity. Do not grant the runtime role ownership, DDL, BYPASSRLS, or access to the protected tenant-role map.

The CI contract verifies tenant isolation, GUC spoof resistance, authenticated two-person approval, idempotency, and append-only behavior. PostgreSQL 14 and 16, concurrency, pool-reuse, backup/restore, and deployment provisioning/revocation tests remain release gates.
