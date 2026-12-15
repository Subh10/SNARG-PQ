# First Provider Adapter Decision: Stripe Test-Mode Reference

**Status:** Proposed implementation baseline; test mode only  
**Scope:** First provider adapter for durable agent tool execution  
**Decision:** Implement a narrowly scoped Stripe PaymentIntent adapter behind the provider capability and reconciliation contracts. Do not enable live-mode dispatch.

## Why Stripe first

Stripe provides a clear resource model for the initial payment action:
- Mutating API v1 requests accept idempotency keys. Stripe stores the first result after endpoint execution begins and returns that result for retries with the same key.
- API v1 idempotency keys are automatically eligible for removal after at least 24 hours. Reusing a key after removal can create a new operation.
- A PaymentIntent can be retrieved by its provider-generated ID to inspect its current status.

Official references:
- https://docs.stripe.com/api/idempotent_requests
- https://docs.stripe.com/api/payment_intents/retrieve

This is sufficient for a controlled test-mode adapter, but it is not a universal exactly-once guarantee and does not eliminate ambiguous outcomes.

## Capability classification

Treat the adapter as **Class A only within a bounded, verified window and only when the PaymentIntent ID is known or the original idempotent response can still be recovered**.

Persist before dispatch:
- provider = Stripe;
- API family/version and environment (test or live);
- Stripe account/connected-account scope, if applicable;
- exact API endpoint and region/routing profile;
- original provider idempotency key;
- request digest and canonicalization version;
- first-dispatch timestamp and conservative local retry deadline;
- provider object ID (pi_...) once observed;
- all provider request IDs and response evidence, with secrets and payment data redacted.

Use a conservative retry deadline shorter than Stripe's documented 24-hour minimum retention, configured by policy rather than hard-coded as an assumption. Never retry with a new provider key to resolve an ambiguous original request.

## Reconciliation rules

1. If a PaymentIntent ID is persisted, retrieve that exact object using the server-side credential and verify account/environment ownership before interpreting its status.
2. If the original create response was lost but the idempotency retention deadline has not elapsed, a retry may use only the exact original key and byte/semantic-equivalent request. Parameter mismatch is a hard error.
3. If the retention deadline has elapsed and no provider object ID or authoritative evidence exists, transition to UNKNOWN and require manual/provider-supported reconciliation. Do not issue a fresh create request.
4. A retrieved nonterminal status remains pending/unknown; do not infer success from request acceptance.
5. Webhooks are supplementary evidence: verify signatures, deduplicate event IDs, persist raw verified event metadata, and reconcile against the canonical provider object. A webhook is not a reason to bypass tenant, principal, grant, or approval checks.
6. Provider retrieval failure, account mismatch, environment mismatch, inconsistent observations, or unavailable provider status never authorizes a retry with a new key.
7. Capture, refund, payout, transfer, and connected-account operations are out of scope for this first adapter. Each requires a distinct operation contract, limits, approval policy, and failure/reconciliation tests.

## Security and authority boundaries

- No model may create or choose provider credentials, account scope, idempotency keys, or authorization decisions.
- The trusted server derives tenant, principal, operation, provider account, and grant context.
- Secrets remain in a tenant-scoped secret manager; never in source, logs, prompts, audit payloads, or provider evidence.
- Require explicit human approval for any future live-mode consequential action.
- Default-deny live mode in code and deployment configuration. Test-mode credentials only for the initial integration.
- Enforce amount/currency/recipient allowlists and immutable approval binding before any dispatch is enabled.
- Provider adapter must not make network calls inside database transactions.

## Acceptance gates before implementation is considered safe

- Test-mode integration only, with a dedicated restricted account.
- Contract tests for same-key/same-payload replay, same-key/different-payload rejection, concurrent duplicate submission, timeout before response, timeout after provider commit, and provider 5xx.
- Reconciliation tests for known PaymentIntent ID, lost create response, stale/nonterminal status, webhook duplication/reordering, invalid webhook signature, account/environment mismatch, and expired idempotency window.
- Verify the exact API-version behavior and account scope against current official documentation and test-mode behavior.
- Persist evidence and prove tenant isolation, authorization revalidation, audit append-only behavior, and stale-worker fencing.
- Independent review of the adapter and operational runbook.
- Live mode remains disabled until separately approved.

## Explicit non-goals

This decision does not claim provider certification, production readiness, exactly-once execution, PCI compliance, or authorization to move real funds. The adapter is a test-mode engineering milestone only.
