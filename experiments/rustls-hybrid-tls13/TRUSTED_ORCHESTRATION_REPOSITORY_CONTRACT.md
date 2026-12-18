# Trusted Rust orchestration repository contract

## Purpose

The Rust adapter in `src/postgres_orchestration_repository.rs` connects the M7 in-memory orchestration contracts to migration `0016_trusted_orchestration_persistence.sql`. It persists workflow versions, audit events, approval requests, and terminal approval decisions. It does not execute connectors or enable autonomous response.

## Tenant identity and pool rules

- Construct one `TrustedPostgresOrchestrationRepository` per tenant-specific PostgreSQL LOGIN credential.
- Never share a `PgPool` between tenant identities. Pool construction belongs to the authenticated service boundary; the expected login and tenant passed to the repository are assertions, not credentials.
- Every repository operation begins a transaction and checks both `session_user` and `aegis_authority.current_tenant_id()` before any tenant data access.
- The adapter never sets or reads `snarg.tenant_id` as an identity source. A caller-set GUC cannot override the resolver.
- The database LOGIN must be mapped and enabled in the protected role-to-tenant map and granted `snarg_tenant_runtime`. `SET ROLE` may select the runtime role; it must not replace `session_user`.
- Unmapped or disabled logins fail closed through the resolver. A mismatched login/tenant binding fails before repository SQL is issued.

## Lifecycle mapping

1. `create_workflow` validates the core `SecurityWorkflow` and stores it as an immutable draft. Serialization is explicit and includes only typed fields; connector permissions remain disabled and execution remains disabled.
2. `activate_workflow` permits only the database-enforced draft-to-active transition.
3. `append_audit_event` appends a minimal event against an explicit workflow version. Database uniqueness enforces tenant/workflow-scoped idempotency.
4. `request_approval` persists a request only for an active workflow step requiring human approval. The requester identity must equal the authenticated database LOGIN.
5. `record_approval_decision` accepts only approved/rejected terminal decisions. The adapter checks the expected LOGIN and the database trigger independently rejects self-approval and duplicate decisions.

Each method uses a single transaction and commits only after all checks and writes succeed. Database RLS, composite foreign keys, constraints, and append-only triggers remain authoritative.

## Security boundary and non-goals

This adapter does not authenticate users, provision database credentials, establish tenant role mappings, or manage connection-pool lifecycle. Those are responsibilities of the trusted application/deployment boundary. It does not implement worker leases, connector execution, notification delivery, approval expiry/revocation, external audit export, or autonomous remediation.

The older agent repository uses the caller-set `snarg.tenant_id` GUC and is intentionally not reused by this adapter. That older pattern must not be treated as a trusted tenant identity model.
