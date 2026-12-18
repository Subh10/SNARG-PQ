# SNARG-PQ Active Telemetry — Ingestion Contract

**Status:** M2 design baseline. This document specifies the first implementation slice; it is not evidence of a running telemetry service or production deployment.

## Objective

Provide attributable, tenant-isolated, tamper-resistant runtime evidence for agent, model-gateway, policy, tool, and connector activity. The first slice is an authenticated event-ingestion contract and durable append-only PostgreSQL store. Detection, alerting, SIEM export, and response orchestration are downstream consumers, not part of this ingestion milestone.

## Trust boundaries

1. Derive tenant and actor identity from authenticated service/workload credentials and the trusted PostgreSQL tenant identity introduced by migration 0011. Never accept tenant identity from an event JSON body, model output, user-controlled header, or `snarg.tenant_id` GUC.
2. Bind each event to an authenticated producer identity, producer type, tenant, environment, and credential/key version. A producer may emit only its own allowed event classes.
3. Treat event payloads, model outputs, tool results, trace baggage, and external webhook fields as untrusted data. Validate them against versioned schemas and size/depth limits before persistence.
4. Never store raw credentials, access tokens, private keys, full payment data, or unrestricted prompt/response bodies in telemetry. Prefer redacted metadata and content digests.
5. Keep telemetry ingestion separate from authorization decisions. A telemetry event is evidence, not proof that an action was permitted.

## Canonical event envelope

Every accepted event has:

| Field | Contract |
|---|---|
| event_id | Producer-generated UUID; stable across retries |
| tenant_id | Derived by server/database identity, not trusted from payload |
| producer_id / producer_type | Authenticated workload identity and bounded type |
| environment | Authenticated deployment environment |
| event_type | Namespaced, allow-listed event name |
| schema_version | Positive version for the event payload schema |
| occurred_at | Producer timestamp, bounded for clock skew |
| received_at | Database/server timestamp; authoritative ingestion time |
| correlation_id | Stable workflow/request correlation identifier |
| trace_id / span_id / parent_span_id | W3C-compatible trace identifiers where available |
| sequence_no | Optional monotonic producer sequence for gap detection |
| severity | Fixed enum; informational severity is not an alert decision |
| payload | Validated, minimized JSON object |
| payload_digest | SHA-256 over canonicalized accepted payload bytes |

Deduplication is tenant- and producer-scoped. Replaying the same event identifier with the same digest returns the original acceptance result; reusing it with a different digest is rejected and itself recorded as a security signal. Ordering is not assumed across producers. Consumers must handle duplicates and late arrival.

## Initial event taxonomy

- `agent.lifecycle.*`: registration, activation, suspension, revocation, expiry.
- `agent.invocation.*`: accepted, denied, started, completed, failed, timed out.
- `model.request.*`: routed, denied, completed, failed; record provider/model deployment identifiers and policy decision, not secret credentials or unrestricted content.
- `policy.decision.*`: allow/deny, policy revision, reason code, evaluation duration.
- `tool.execution.*`: intent, authorization, approval, dispatch, result, reconciliation, manual-review transitions.
- `connector.health.*`: connection state, rate-limit, authentication failure, outage/recovery.
- `security.signal.*`: schema violation, identity mismatch, replay conflict, suspicious rate, tenant-boundary denial.

Event names and payload schemas are versioned and allow-listed. Unknown event types or schema versions fail closed at ingestion.

## Ingestion and durability semantics

1. Authenticate producer and derive tenant/environment from trusted credentials.
2. Validate producer-to-event-type authorization, envelope, timestamps, identifiers, payload schema, and configured limits.
3. Canonicalize and digest the minimized payload.
4. Persist the event and its deduplication identity atomically.
5. Return an acknowledgement only after transaction commit.
6. Publish downstream work through a transactional outbox; never acknowledge an event that exists only in process memory.
7. Consumers use idempotent checkpoints and retry with bounded backoff. Poison events go to a tenant-scoped quarantine/dead-letter state with restricted access and explicit retention.

The first PostgreSQL implementation must use the migration 0011 `session_user` tenant resolver for row-level security. Runtime roles receive INSERT and the minimum deduplication/read privileges required by the service; they do not own telemetry tables and cannot UPDATE, DELETE, TRUNCATE, disable triggers, or alter policies. Append-only behavior is defense in depth; database owners remain privileged and require separate administrative controls.

## Delivery and trace model

- The event table is the durable source of telemetry evidence.
- A transactional outbox records pending publication in the same transaction as event acceptance.
- Delivery is at-least-once; consumers deduplicate by immutable event identity.
- Trace context is correlation metadata only and never an authentication or authorization input.
- Cross-service trace links must preserve tenant boundaries; no query or export may join tenants by correlation ID alone.
- Retention, legal hold, deletion, and export policies are tenant-configurable and auditable. The initial implementation must document its default retention and avoid claiming WORM storage or cryptographic tamper-proofing.

## Privacy and abuse controls

- Enforce request, event, and payload byte limits; JSON depth and key-count limits; timestamp skew bounds; producer rate and concurrency quotas.
- Redact secrets and sensitive fields before durable storage. Reject payloads containing prohibited credential fields rather than silently persisting them.
- Use TLS for transport and authenticated producer credentials with rotation and revocation.
- Restrict telemetry queries by tenant, role, purpose, and time range; audit administrative exports.
- Avoid raw prompt/response capture by default. Store model, policy, template, retrieval and tool version identifiers plus bounded decision metadata.
- Treat high-volume or malformed producers as untrusted; rate-limit and quarantine without blocking unrelated tenants.

## M2 acceptance gates

- Migration creates tenant-scoped event, deduplication, and transactional-outbox structures with trusted RLS policies using `aegis_authority.current_tenant_id()`.
- Append-only controls prevent runtime UPDATE/DELETE/TRUNCATE and reject conflicting event-ID replays.
- Adversarial tests prove tenant A cannot read, insert into, or publish tenant B events by forging JSON tenant fields, GUC values, correlation IDs, trace IDs, or producer IDs.
- Retry tests prove identical replays are idempotent and conflicting replays fail closed.
- Outbox tests prove event persistence and publication intent are atomic, including rollback and worker-retry cases.
- Tests cover malformed schema, unknown event version/type, oversized payload, timestamp skew, duplicate delivery, and producer authorization failure.
- CI executes the migration and tests on the supported PostgreSQL matrix. Production credential provisioning, pool isolation, retention, and operational runbooks remain separate deployment gates.

## Explicitly out of scope for this slice

Streaming analytics, anomaly detection models, alert routing, SIEM/SOAR connectors, AI-generated investigations, playbooks, and automated response. Those features must consume the authenticated, durable event contract above; they must not bypass the authority and approval boundary.
