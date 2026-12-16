# SNARG-PQ Active Telemetry — Detection and Correlation Contract

**Status:** M3 deterministic detection foundation. This is a database-backed reference contract, not a streaming detection service or production SOC.

## Trust and execution boundary

- Detection runs only after an event is durably accepted by the M2 telemetry store.
- Tenant identity is resolved from PostgreSQL `session_user` through migration 0011. Event IDs are lookup keys, never tenant credentials.
- The evaluator is SECURITY INVOKER and runs under the caller's tenant RLS. It cannot read another tenant's events, rules, alerts, or evidence.
- Detection produces evidence and alert state only. It does not authorize tools, change agent policy, dispatch actions, or invoke response automation.

## Rule model

A tenant rule matches one exact, allow-listed event type, a minimum event severity, and a producer-scoped threshold within a bounded time window. Limits are enforced in DDL: threshold 1–10,000 and window 1–86,400 seconds. The first implementation intentionally avoids arbitrary SQL, regex execution, model-generated predicates, and cross-tenant correlation.

A rule's stable key and producer/event tuple form its alert fingerprint. Repeated matches update the same alert; resolved alerts reopen when new qualifying evidence arrives. Every qualifying event is linked to the alert through an immutable evidence association.

## Evaluation

The application invokes `aegis_authority.evaluate_telemetry_detection(event_id)` after event commit. The evaluator:
1. resolves the authenticated tenant;
2. fetches the event only within that tenant;
3. selects enabled exact-event rules;
4. checks severity and counts matching events from the same producer within the configured window;
5. upserts an alert only when the threshold is met; and
6. links the triggering event as evidence.

The function does not claim a durable stream consumer, scheduling, late-arrival reconciliation, distributed locking, alert routing, or exactly-once processing. Callers must retry safely; alert identity and evidence uniqueness make repeated evaluation idempotent for a given event.

## M3 acceptance gates

- PostgreSQL 14+ schema migration for tenant-scoped rules, alerts, and event evidence.
- Forced RLS on all three tables using the trusted tenant resolver.
- Deterministic threshold evaluation with bounded rule parameters and no dynamic SQL.
- Cross-tenant rule/alert/evidence invisibility and cross-tenant event evaluation rejection.
- Repeated evaluation does not duplicate alert evidence.
- CI runs the migration and adversarial contract on PostgreSQL 16.

## Remaining beyond this slice

A production event consumer, durable checkpoint/lease protocol, event-time late-arrival handling, alert lifecycle API and audit, notification routing, SIEM export, anomaly models, investigation copilot, and approved response playbooks remain separate milestones.
