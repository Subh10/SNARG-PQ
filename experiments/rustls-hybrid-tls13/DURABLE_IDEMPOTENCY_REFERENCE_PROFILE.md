# Durable idempotency and crash-recovery reference profile

**Status:** Owner-approved technology-neutral reference baseline (2026-12-11). Design/acceptance criteria only; no production middleware, database schema, provider adapter, or operational runbook is implemented by this document.

**Related:** `APP_LAYER_SECURITY_DESIGN.md` Sections 9–11; PR #36 `PROTOCOL_CONSTRUCTION_DECISION_RECORD.md` Section 17.

## 1. Recommended reference defaults

These defaults are approved by the project owner for the technology-neutral AEGIS-PQ reference profile. They do not select a database or downstream provider.

1. **Idempotency key:** client-generated, cryptographically random, at least 128 bits of entropy; encode as an opaque string. Treat it as a deduplication identifier, never as a credential. Enforce a maximum length and reject malformed values.
2. **Scope:** unique key over `(tenant_id, principal_id, operation_id, idempotency_key)`, with the authenticated tenant/principal derived only from verified server context. Bind target resource, operation version, and all semantically relevant request fields into the immutable request digest.
3. **Canonical request binding:** store a canonicalization/profile version and digest algorithm identifier with every record. For JSON requests, use RFC 8785 JSON Canonicalization Scheme only where the API schema has unambiguous JSON semantics; reject duplicate object member names and unsupported numeric/Unicode forms before canonicalization. For non-JSON payloads, define a media-type/schema-specific deterministic byte representation rather than pretending generic JSON canonicalization applies. Hash the resulting bytes with SHA-256 for the initial reference profile. Any future digest/profile change is versioned; never silently reinterpret an existing key under a new canonicalizer.
4. **Atomic local intent:** in one database transaction, reserve the scoped key, persist immutable business intent and authorization/approval evidence references, and append one durable outbox event. Do not perform network calls to downstream providers inside this transaction.
5. **Worker ownership:** use a bounded lease plus a monotonically increasing fencing generation enforced by conditional writes/compare-and-swap. A lease timeout permits a new owner to reconcile; it does not prove that a provider operation did not happen. Stale generations cannot write state or publish terminal outcomes.
6. **Provider key:** generate one opaque provider idempotency key per operation and persist it atomically before dispatch. Reuse exactly that same key for all safe retries/reconciliation attempts. Do not derive it from tenant or user data. Record provider key scope, retention window, and documented deduplication semantics per endpoint.
7. **Ambiguous submission:** after a request may have reached the provider, a timeout, lost connection, process crash, or lost response moves the operation to `UNKNOWN`. Query authoritative provider status or retry only with the same provider key when the provider contract guarantees deduplication. Otherwise require manual/provider-specific reconciliation; automatic resubmission is prohibited.
8. **Terminal outcome:** `COMMITTED` and `FAILED_FINAL` are immutable for the scoped key and request digest. A correction is a new explicitly authorized business operation, not mutation of the old result.
9. **Authorization:** re-evaluate current authorization before a retry triggers work and before any stored result is disclosed. A revoked principal may be denied access to the result without rewriting the historical operation outcome.
10. **Retention:** define a per-operation replay-risk retention period before enabling the operation. Retain a minimal tombstone after sensitive result deletion for at least the full deduplication/replay window and any longer business/legal requirement. Never permit key reuse while a prior side effect could still be replayed or reconciled.

## 2. State and transition policy

Use the state graph in `APP_LAYER_SECURITY_DESIGN.md` Section 10.2. The implementation must reject and audit every unlisted transition. In particular:

- `PENDING → EXECUTING` requires a newly issued fencing generation.
- `EXECUTING → UNKNOWN` is mandatory when submission may have occurred but no authoritative outcome is available.
- `UNKNOWN → RECONCILING` obtains a new fencing generation and performs status lookup/reconciliation before considering a retry.
- `FAILED_RETRYABLE → EXECUTING` is allowed only with evidence of non-execution or a provider's documented same-key deduplication guarantee.
- A stale worker cannot commit even if it later receives a success response; the current reconciliation owner must establish and record the authoritative outcome.

A database lease alone is insufficient: every state/result write must include the current fencing generation or equivalent version predicate.

## 3. Provider capability policy

Classify every consequential operation separately for each provider endpoint:

| Class | Provider capability | Permitted automatic behavior |
|---|---|---|
| A | Documented idempotency plus authoritative status lookup | Reconcile by provider key/reference; retry only with the same key within documented semantics. |
| B | Documented idempotency, no status lookup | Same-key retry only within the documented deduplication window; escalate after expiry/ambiguity. |
| C | Status lookup, no provider idempotency | Query first; retry only if provider contract makes absence authoritative and race-safe. |
| D | Neither capability | No automatic retry after ambiguous submission; manual reconciliation or integration redesign. |

Do not generalize a provider's guarantee across endpoints, account types, or API versions. Preserve the provider contract/documentation version used for the classification.

## 4. Required failure-injection tests

The Section 10.4 matrix remains mandatory. For each enabled operation/provider pair, tests must additionally assert:

- concurrent duplicate reservations yield one scoped record and one outbox intent;
- local transaction rollback leaves neither partial business intent nor dispatchable outbox event;
- crash after local commit but before dispatch is recovered by outbox delivery without creating a second intent;
- crash immediately before dispatch is safe to recover;
- provider acceptance followed by lost response becomes `UNKNOWN`, with no second side effect;
- provider success followed by worker crash is recovered by lookup/same-key reconciliation;
- an expired worker's fencing generation cannot commit after a newer worker takes ownership;
- altered body, target resource, tenant, principal, or operation version conflicts with the original key;
- authorization revocation blocks action/result disclosure on retry;
- delayed duplicate delivery after result deletion is blocked by the retained tombstone.

Tests must use multiple database connections and multiple worker processes. An in-memory mutex test is not evidence for uniqueness, transaction durability, fencing, failover, or provider-side deduplication.

## 5. Decisions intentionally left deployment-specific

The following must remain OPEN until the actual system and provider contracts are known:

- database engine/version, isolation level, durability and failover guarantees;
- canonical request schema for each operation and any non-JSON encoding;
- idempotency key lifetime, request expiry, retention/tombstone duration and legal deletion requirements;
- lease duration, heartbeat, clock source and reconciliation scheduling;
- provider endpoints, key scope/retention, status lookup consistency and capability class;
- manual reconciliation owner, escalation SLA, audit access and runbook;
- operation-specific approval and authorization policy.

No database, queue, cloud provider, payment processor, or PKI vendor is selected here. No universal exactly-once guarantee is made.

## 6. Exit criteria

This design gate can be marked **DESIGN BASELINE READY FOR OWNER REVIEW** only when the owner accepts or changes the technology-neutral defaults above. It can be marked **IMPLEMENTATION ACCEPTED** only after a concrete database/provider mapping, migrations, multi-process failure-injection evidence, operational reconciliation procedures, and independent application-security review are complete.

**Current disposition: REFERENCE DESIGN BASELINE APPROVED BY OWNER (2026-12-11).** The technology-neutral defaults in this document are accepted for continued design and implementation planning. Deployment mapping remains OPEN: database, queue, provider endpoints/contracts, canonical schemas, retention periods, lease timing, operational ownership, and per-operation authorization/approval policy must be selected and evidenced before production implementation. This approval does not claim implementation, exactly-once effects, production readiness, or independent security review.