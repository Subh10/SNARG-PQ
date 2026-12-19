# Optional vector search integration boundary

**Status:** Owner-approved architecture boundary (2026-12-11). This document does not add a vector database dependency, select a vendor, or claim an implementation exists.

**Related:** DATABASE_TRANSACTION_ARCHITECTURE_COMPARISON.md; DURABLE_IDEMPOTENCY_REFERENCE_PROFILE.md; APP_LAYER_SECURITY_DESIGN.md.

## 1. Decision boundary

AEGIS-PQ's authoritative transactional state remains in PostgreSQL and/or MySQL/InnoDB. Optional vector/search systems are derived retrieval indexes, not authoritative transaction stores.

Candidate integrations:
- Qdrant — dedicated vector retrieval and metadata filtering.
- Milvus — dedicated vector workloads with configurable consistency choices.
- Elasticsearch — lexical, vector, and hybrid retrieval.

The adapter must be provider-neutral. An application may enable one provider, multiple providers, or none. Core protocol, authentication, authorization, idempotency, and transaction correctness must not depend on any vector database.

## 2. Data ownership and consistency

1. Authoritative business records, tenant ownership, permissions, operation state, approvals, idempotency keys, outbox events, and audit records live in the transactional system.
2. Search documents and embeddings are derived data. They may be delayed, stale, duplicated during retries, or rebuilt.
3. Publish index-update intents through the transactional outbox; process them asynchronously and idempotently.
4. Use stable source record IDs plus monotonically increasing source versions. Consumers must reject stale updates and make deletes/tombstones version-aware.
5. Reconciliation must detect indexing lag and missing/deleted records. Rebuild from authorized source records; never reconstruct authoritative state from vector results.
6. A vector search result is a candidate, not proof of authorization or existence. Re-fetch the source record and re-check current tenant, principal, resource, and action permissions before disclosing content or performing any consequential action.
7. Eventual or bounded-staleness search results must never be used to decide whether a payment, approval, privileged action, or other consequential operation is permitted or committed.

## 3. Security requirements

- Enforce tenant isolation in server-side query construction and provider-side filters where available; do not trust client-supplied tenant filters.
- Reauthorize every returned candidate against the authoritative policy/data source before exposing protected content. Filtering in the vector engine is defense-in-depth, not the sole access-control boundary.
- Minimize indexed payloads. Prefer opaque record identifiers and only the metadata needed for retrieval; avoid indexing credentials, private keys, tokens, payment secrets, or unnecessary sensitive fields.
- Treat embeddings as potentially sensitive derived data. Apply the same classification, access control, retention, encryption, audit, and residency review as the source data; do not assume embeddings are anonymous.
- Authenticate service-to-service access, restrict network reachability, rotate credentials, and log administrative/index lifecycle actions without logging sensitive vector payloads.
- Define deletion propagation, tombstone retention, backup expiry, and re-embedding behavior. A source deletion must trigger removal or an approved tombstone policy in every configured search provider.
- Treat retrieved text and metadata as untrusted input. Retrieval must not grant instructions, permissions, or tool authority to an AI agent.

## 4. Adapter contract

Define a narrow provider interface around:
- create/update/delete by stable source ID and source version;
- upsert idempotency and stale-version rejection;
- query with server-generated tenant/security filters;
- return candidate IDs, scores, provider metadata, and index/source version;
- health/readiness and indexing-lag metrics;
- collection/index schema versioning, migration, export/rebuild, and deletion verification.

Provider-specific capabilities must be explicit. Do not pretend all providers have identical consistency, filtering, ranking, backup, or deletion semantics. The adapter should expose capability flags and fail closed when a required security property is unsupported.

## 5. Provider selection guidance

| Provider | Appropriate use | Key evaluation points |
|---|---|---|
| Qdrant | Dedicated vector retrieval, payload filtering, hybrid retrieval | Replica consistency choices, payload-index discipline, tenant isolation, backup/restore, filtering recall |
| Milvus | Large-scale dedicated vector workloads | Selected consistency level, deployment complexity, metadata filtering, backup/restore, tenant isolation |
| Elasticsearch | Existing search estate; lexical + vector + hybrid retrieval | Cluster operational footprint, vector mapping/model lifecycle, document-level security, hybrid ranking, snapshot/restore |

These are candidate-fit notes, not performance rankings or certification.

## 6. Required conformance and failure tests

For every provider adapter:
1. Cross-tenant candidate isolation, including malicious or omitted client filters.
2. Permission revoked after indexing but before query; candidate must not disclose protected data.
3. Stale upsert arriving after a newer version; stale data must not overwrite.
4. Duplicate outbox delivery; result remains idempotent.
5. Delete followed by delayed stale upsert; deleted record must not reappear.
6. Provider outage, timeout, partial indexing, and recovery; core transactions continue safely and lag is observable.
7. Rebuild from authoritative records and verify source-version consistency.
8. Backup/restore and deletion-retention behavior.
9. Prompt-injection/untrusted retrieved content cannot alter authorization or tool permissions.
10. No vector result can transition an operation to COMMITTED or authorize a consequential action.

## 7. Scope and exit status

Vector search is an optional application capability, not a dependency of the AEGIS-PQ TLS/protocol core or durable idempotency state machine. Initial implementation should begin only after the transactional outbox and source-of-truth boundaries are stable.

**Status:** Architecture boundary approved by project owner (2026-12-11). No Qdrant, Milvus, or Elasticsearch provider has been selected, integrated, benchmarked, or security-validated.
