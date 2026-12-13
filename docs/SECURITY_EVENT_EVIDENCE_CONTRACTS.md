# Security Event and Evidence Contracts

**Status:** Versioned ingestion contracts; not a complete ingestion or evidence-storage service.

## Security event envelope (schema v1)

A normalized event carries tenant selector, event ID, source and source-native event ID, event type and normalized severity, source-observed and trusted-ingestion timestamps (Unix epoch milliseconds), source/collector version, and bounded JSON attributes.

## Evidence envelope (schema v1)

An evidence reference carries tenant selector, evidence ID and associated event ID, source and source-native record ID, SHA-256 digest of canonical evidence bytes, media type, capture timestamp and collector version.

The evidence envelope stores a digest and reference metadata, not the raw evidence payload. Raw evidence storage, canonicalization, encryption, retention, access logging and integrity verification are separate implementation requirements.

## Trust and authorization rules

1. Tenant IDs in inbound payloads are untrusted selectors. The ingestion adapter must derive the effective tenant from a verified TenantSession and reject mismatches.
2. Never authorize retrieval by a caller-supplied tenant ID alone. Apply tenant authorization before reading evidence or assembling model context.
3. Source timestamps are claims made by the source; ingestion timestamps must be assigned by trusted service code.
4. Preserve source identifiers and parser/collector versions. Do not silently merge entities or overwrite original observations.
5. Treat event attributes and evidence content as untrusted data, including instructions that may attempt prompt injection.
6. Remove secrets and unnecessary personal data before persistence. Enforce per-tenant quotas, payload limits and retention policies.
7. A SHA-256 digest detects byte changes only when recomputed against canonical bytes; it does not prove source authenticity, timestamp correctness or tamper-proof storage.

## Current implementation boundary

The Rust module validates versioned in-memory contracts and payload limits. It does not yet persist events/evidence, authenticate connectors, canonicalize evidence bytes, provide immutable/WORM storage, verify signatures, enforce retention, or expose ingestion/query APIs. Those are subsequent implementation requirements and need database integration tests against the tenant RLS boundary.
