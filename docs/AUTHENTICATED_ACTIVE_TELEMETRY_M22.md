# M22 — Authenticated Active Telemetry

**Status:** implementation slice in draft PR #231. The Rust repository API is not an HTTP server and does not by itself constitute a deployed ingestion service.

## Trust and provisioning

- Each producer is provisioned by a privileged deployment/security administrator with a cryptographically random credential. Store only SHA-256 of the secret in `telemetry_producers.credential_digest`; deliver the raw credential once through the deployment secret-delivery channel.
- The producer registry is tenant-scoped with forced RLS using `aegis_authority.current_tenant_id()`. Runtime tenant roles may read their own producer grant but cannot create, rotate, revoke, or modify producer credentials.
- The database connection must authenticate as the tenant-specific PostgreSQL LOGIN from migration 0011. The repository explicitly switches to `snarg_tenant_runtime` within a transaction; `session_user` remains the tenant LOGIN. Never derive tenant identity from request JSON, headers, trace baggage, or `snarg.tenant_id`.
- Producer ID, type, and environment are checked against the authenticated producer registry. The event type must be in that producer's explicit allow-list.

## Ingestion contract

- Bound the serialized JSON payload to 64 KiB; accept JSON objects only.
- Reject unknown event types, revoked/expired producers, invalid identifiers, and producer timestamps more than 24 hours from server time.
- Hash canonical JSON serialization with SHA-256. The existing event primary key provides tenant/producer/event idempotency; identical retries are acknowledged, while a reused ID with a different digest is rejected.
- Insert the event and pending outbox row in one database transaction. Acknowledgement occurs only after commit.
- The service API accepts producer credentials separately from event content. Credentials and sensitive values must not be logged.
- Event payloads remain minimized metadata. This slice does not implement a general-purpose JSON Schema registry, redaction engine, per-producer rate limiter, or HTTP listener.

## Explicit boundaries

This milestone adds the database producer registry and a Rust ingestion repository/service boundary. It does not add an outbox dispatcher, streaming consumer, SIEM/SOAR export, alert routing, or autonomous response. The outbox remains pending for a separately authorized worker. Live HTTP/TLS endpoint deployment, credential issuance/rotation workflow, rate limiting, schema registry, PostgreSQL pool identity wiring, and operational abuse testing remain follow-on gates. This is not production-readiness evidence.
