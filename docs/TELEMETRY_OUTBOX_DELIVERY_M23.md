# M23 — Durable telemetry outbox delivery

M23 adds a tenant-scoped PostgreSQL lease repository for the M2 transactional outbox.

## Delivery lifecycle
1. A worker connects using the tenant's trusted PostgreSQL LOGIN; the repository never accepts a tenant ID.
2. `claim_one` selects one due pending event or expired lease using `FOR UPDATE SKIP LOCKED`, increments attempts and fencing token, and records a bounded lease.
3. The caller publishes outside the database transaction. The sink must support an idempotency key derived from tenant, producer, and event ID because a crash after remote delivery but before acknowledgement can cause redelivery.
4. `mark_published` succeeds only for the active worker/fencing generation and an unexpired lease.
5. `record_failure` uses bounded exponential backoff and transitions exhausted events to dead-letter. Error codes are identifiers, never raw exception text.

## Safety and operational boundaries
- Lease duration is bounded; worker ID and error code inputs are validated.
- Expired leases are reclaimable and every reclaim increments the fencing token.
- Stale workers cannot acknowledge or schedule retries after a later worker has reclaimed the row.
- A delivery may occur more than once. Exactly-once delivery to an arbitrary external sink is not claimed.
- This module is a persistence/lease primitive, not a running dispatcher, scheduler, transport, SIEM connector, or autonomous response engine. A separate worker host, sink contract, rate limiting, metrics, alerting, operational recovery, and load/failure testing remain required.
