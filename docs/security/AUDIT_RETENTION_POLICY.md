# SNARG-PQ audit retention policy

## Baseline

SNARG-PQ's default minimum retention for durable orchestration audit events is **one calendar year (12 months)** from the database-recorded event timestamp. The PostgreSQL policy row is seeded with `interval '1 year'` and rejects any value below one year. Operators may configure a longer interval through a reviewed database-owner change; shortening below one year is not supported by this migration.

This is a product baseline, not a claim that one year satisfies every customer's legal, regulatory, contractual, or sector-specific obligations. Deployments must map applicable requirements and configure a longer period where needed.

## Legal holds

A legal hold is scoped to a tenant, workflow, and workflow version. A hold must include a reason and placing actor. Placement details are immutable; release requires a distinct actor, timestamp, and reason. A released hold is terminal. Hold records cannot be deleted or truncated through ordinary SQL operations.

## Deletion and archival

This migration does **not** automatically delete or archive audit events. It establishes the minimum-retention policy and legal-hold controls only. Audit events and stream rows reject row mutation and TRUNCATE. Any future archival or deletion worker must be separately reviewed, preserve verifiable integrity and retrieval, honor active legal holds, and emit an independently auditable authorization record before it is enabled.

## Operational requirements

- Keep the database clock synchronized and use database-assigned event timestamps.
- Restrict policy changes to a controlled database-owner/migration process; record change approvals externally until a dedicated policy-change audit path is implemented.
- Review customer-specific retention and data-residency requirements before deployment.
- Test retention configuration, legal-hold placement/release, cross-tenant isolation, and privileged-role boundaries against the actual managed PostgreSQL provider.

## Current implementation boundary

The migration adds a global minimum-retention setting and tenant-scoped legal-hold records. It does not yet provide tenant-specific retention overrides, automated archival, approved purge execution, cryptographic hash-chain verification, or protection against a PostgreSQL superuser/host administrator rewriting the database. Those remain explicit security and operational acceptance gates; database triggers are not a substitute for independent immutable backups or external tamper-evident storage.
