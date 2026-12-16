# Trusted orchestration run queue contract

## Scope
Migration `0017_trusted_orchestration_run_queue.sql` adds a durable, tenant-isolated queue for **approved dry-run proposals**. It does not execute connectors, call external systems, or perform autonomous remediation.

## Admission
A run request is insertable only when:
- Its workflow version is active.
- Its step exists and explicitly requires human approval.
- Its approval request has a durable `approved` decision.
- The immutable proposal is accompanied by a 32-byte digest.
- The request is created by the authenticated PostgreSQL LOGIN.

The database binds the request to the exact tenant, workflow version, approval, and step. The proposal and digest cannot subsequently be rewritten.

## Worker lease protocol
- Each worker uses a dedicated tenant-mapped PostgreSQL LOGIN and a tenant-specific pool.
- Each transaction sets the shared NOLOGIN runtime role, then relies on `session_user` and `aegis_authority.current_tenant_id()`; caller-set GUCs are not identity.
- Workers claim pending work with `FOR UPDATE SKIP LOCKED`.
- A lease has a bounded expiry and a monotonically increasing fencing token.
- Expired leases may be reclaimed only by advancing the fencing token.
- Append-only lease evidence must match the current lease owner and token.
- Tenant RLS is enabled and forced on queue and lease-evidence tables.

## Explicit non-goals
No run completion, connector invocation, external side effect, notification, retry dispatcher, or autonomous response is implemented. A future executor must revalidate approval, workflow status, proposal digest, connector authorization, expiry/revocation, and fencing token immediately before any side effect. This queue alone is not an execution authorization.
