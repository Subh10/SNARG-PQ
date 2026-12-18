# Tenant-Isolated Security Event Store

**Migration:** `0015_tenant_isolated_security_event_store.sql` (reserved after the platform's orchestration migrations 0013–0014)

## Data model

- `security_events`: tenant-scoped normalized event observations with schema version, source/source-event identity, type, severity, observed/ingested times, source version and JSON attributes.
- `security_evidence`: tenant-scoped evidence references linked to an event through a composite (tenant_id, event_id) foreign key. Stores a SHA-256 digest and provenance metadata, not raw evidence bytes.

Both tables use forced row-level security tied to the transaction-local `aegis.tenant_id` context established by `TenantSession`. This remains an experimental tenant-session boundary and must not be treated as production trusted-principal isolation until the database-bound identity broker, tenant-membership authorization, key lifecycle, and runtime role/grant audit are complete. Composite keys prevent evidence from referencing an event in another tenant. Duplicate source event identities within a tenant are rejected rather than silently overwritten.

## Append-only behavior

Database triggers reject UPDATE and DELETE on event and evidence rows. This is an application-database immutability guard, not WORM storage or protection against database owners/superusers, trigger removal, backup tampering or privileged infrastructure compromise. Use separately controlled immutable storage and externally anchored audit/checkpointing for stronger evidentiary guarantees.

## Rust persistence API

- `insert_security_event` validates the event contract, checks the payload tenant against the verified session, and inserts within that session's transaction.
- `insert_evidence_record` validates the evidence contract, checks tenant equality, and relies on the composite foreign key to require a same-tenant event.

All writes must use a `TenantSession` whose identity is established by the trusted database-bound authentication flow; the current integration remains experimental. Never create tenant context from an inbound payload. Keep each operation and its surrounding work in the same transaction and commit only after the complete ingestion unit is validated.

## Deployment and limits

In the integrated migration stream, apply migrations 0011–0015 in order; 0013–0014 are the orchestration approval/outbox migrations, and this event-store migration is 0015. Runtime PostgreSQL credentials must remain least-privilege, non-owner and without BYPASSRLS. The service must authenticate connector sources, assign ingestion timestamps itself, sanitize event attributes, canonicalize and hash evidence bytes before persistence, and store raw evidence in separately protected storage.

This increment does not provide connector integrations, raw evidence storage, evidence signature verification, WORM retention, ingestion HTTP APIs, search endpoints, SOC workflows, or model training. It provides tenant-isolated relational persistence primitives only.
