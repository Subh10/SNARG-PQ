# Provider Reconciliation Contract

**Status:** Reference policy and test model; not a production provider adapter.

## Purpose

An expired worker lease after the durable `dispatching` transition is ambiguous. The provider may have accepted and completed the operation even when AEGIS-PQ did not persist the response. Such executions enter `UNKNOWN`; they must not return to the ordinary pending queue.

This contract defines the evidence required before a worker may resolve an unknown operation or retry it. The executable decision model is `experiments/rustls-hybrid-tls13/src/provider_reconciliation.rs`.

## Provider capability classes

| Class | Provider idempotency key | Operation status lookup | Default posture |
|---|---|---|---|
| A | Guaranteed | Authoritative lookup | Preferred integration |
| B | Guaranteed | Unavailable | Same-key retry only within documented deduplication retention |
| C | Not guaranteed | Available | Query only; absence alone does not permit resubmission |
| D | Not guaranteed | Unavailable | Manual reconciliation; no automatic retry |

An adapter is not Class A or B merely because it accepts a header named “idempotency key”. The provider contract must establish key scope, parameter-mismatch behavior, deduplication duration, persistence across failover, and behavior for concurrent submissions.

## Decision rules

1. A provider-confirmed commit may resolve to `COMMITTED` only after validating provider account, operation, resource, and correlation identifiers.
2. A provider-confirmed terminal failure may resolve to `FAILED_FINAL` only when the provider guarantees no side effect occurred.
3. A pending or processing result remains `UNKNOWN` and is polled with bounded backoff.
4. An authoritative not-found result permits a retry only for Class A and only while the original provider idempotency key remains inside its documented retention window.
5. For Class A/B, an unavailable or eventually-consistent status lookup may permit resubmission with the exact original persisted provider key while that key remains retained. This relies on the provider's tested idempotency guarantee, not on absence of a status record.
6. Class C/D never automatically resubmit an ambiguous operation. A status lookup can provide evidence for a human or a provider-specific reconciliation procedure, but not a generic retry authorization.
7. An expired key, mismatched payload, unknown provider account, conflicting status, or unverified provider response requires manual reconciliation.
8. Never mint a new provider idempotency key for an ambiguous execution. Never silently regenerate or alter the semantic request.

## Required adapter contract

Before an adapter can be enabled, it must publish and test:

- Provider and API version, account/tenant scope, operation identity, resource identity.
- Exact idempotency-key format, scope, retention, duplicate response semantics, and parameter mismatch behavior.
- Status lookup consistency guarantees, lookup identifiers, terminal-state semantics, and retention.
- Authentication, destination identity, TLS trust, request/response integrity, and secret handling.
- Rate limits, retry/backoff bounds, timeout behavior, and provider outage behavior.
- Evidence mapping from provider response to AEGIS-PQ execution state.
- Concurrency tests for duplicate submissions and delayed responses.
- Failure-injection tests covering crash before submit, after provider acceptance, after side effect, and before local result commit.

## Security boundary

The policy function is deliberately pure and performs no network I/O. It is not evidence that any provider meets a capability class. An adapter must supply verified, provider-specific evidence and the persisted original key-retention status. Database fencing tokens prevent stale local writes but do not fence a provider unless that provider explicitly enforces the token.

**Current gate:** no provider adapter is enabled; external consequential dispatch remains disabled. Class A is the preferred first integration, subject to a real provider's documented contract and independent tests.
