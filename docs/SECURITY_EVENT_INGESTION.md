# Security Event Ingestion and Connector Framework

## Purpose

PR #135 adds the first application-layer ingestion contract above the tenant-isolated event/evidence store. It defines a source connector interface, normalized records, bounded batches, validation, and persistence through an already verified `TenantSession`.

## Connector contract

A connector supplies a stable `ConnectorDescriptor` and implements `SecurityEventConnector::normalize`. It receives decoded source records and a tenant identifier supplied by trusted application orchestration. It must map source-specific fields into schema-versioned `SecurityEvent` and optional `EvidenceRecord` values.

The trait is deliberately transport-neutral. It does not implement vendor API clients, webhook authentication, polling, retries, scheduling, secret storage, or an HTTP server.

## Ingestion invariants

- The tenant session, not a connector payload or request field, is the authorization boundary. The connector descriptor is validated and every normalized event/evidence source must match the configured connector identity.
- Event and evidence records must pass their schema validators.
- A batch contains 1–100 events and at most 200 evidence references.
- Duplicate event IDs or evidence IDs within a batch are rejected.
- Persistence runs inside a savepoint nested within the caller's verified tenant transaction. A failed insert rolls back the entire batch savepoint while leaving the outer tenant transaction available; the caller must commit the outer transaction only after successful ingestion.
- Database uniqueness, composite tenant foreign keys, forced RLS, and append-only guards remain independent backstops.
- Source timestamps and connector metadata remain claims unless separately verified.

## Intended HTTP adapter (not implemented here)

A future authenticated service adapter may expose a tenant-scoped endpoint such as `POST /v1/security/events:ingest`. Before calling `ingest_batch`, it must:

1. Verify the caller's identity and connector credentials.
2. Resolve the active tenant membership using the verified identity.
3. Enforce connector-to-tenant installation and permission policy.
4. Apply request byte limits, rate limits, replay/idempotency policy, and bounded concurrency.
5. Normalize untrusted source records and stamp ingestion time using trusted service time.
6. Open a `TenantSession`, call `ingest_batch`, then commit the outer tenant transaction only after success or roll it back on failure.

Do not expose a tenant selector as proof of authorization. Do not trust a source-supplied ingestion timestamp.

## Not delivered

This PR does not provide a listening HTTP endpoint, deployed service, live vendor integrations, webhook signature verification, connector credential vault, background queue, retry/dead-letter system, raw evidence object storage, source authenticity guarantees, or production readiness. The event-store migration is numbered 0015 so it can follow the platform's orchestration approval and outbox migrations 0013–0014 without version collision. The connector trait is an extension point, not a working integration catalog.
