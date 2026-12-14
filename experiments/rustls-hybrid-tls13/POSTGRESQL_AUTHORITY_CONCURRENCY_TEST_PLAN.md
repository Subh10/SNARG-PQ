# PostgreSQL Authority Concurrency Hardening — Test Plan

## Purpose

Define deterministic database-level tests for worker claims, lease renewal, authority revocation, agent deactivation, grant revocation, and fencing-token behavior. This document records tested behavior and known boundaries; it is not evidence that all possible races have been eliminated.

## Relevant transaction paths

- **Intent creation:** locks active agent, invocation binding, and tool grant in that order, then inserts the execution intent.
- **Claim:** selects an eligible pending/expired intent with `FOR UPDATE SKIP LOCKED`; agent, binding, and exact grant-version eligibility are evaluated in the statement snapshot. Claim is a reservation, not permission to dispatch.
- **Renewal:** reads the current lease identity, then takes shared locks in order: agent → invocation binding → exact tool grant. It then conditionally updates the execution intent using owner, token, state, and expiry.
- **Authenticated dispatch:** locks verifier profile → issuer → workload → certificate → agent → binding → grant → execution intent, rechecking the lease owner, fencing token, expiry, and exact authority before moving to `dispatching`.
- **Grant revocation:** updates the grant's revocation timestamp and increments its version. Claim/reclaim and renewal now reject revoked or version-mismatched grants; dispatch independently rechecks the grant.
- **Expired-dispatch recovery:** locks execution intents with `SKIP LOCKED` and moves ambiguous dispatches to `unknown`; it does not call external providers.

Claim intentionally does not hold authority-row locks. If a claim completes while a revocation transaction is still uncommitted, the claim is ordered before that revocation. The lease must still fail subsequent renewal/dispatch revalidation once revocation commits. If revocation commits before claim starts, the claim must be denied.

## Deterministic test harness

- Use a disposable PostgreSQL database and independent connections/transactions.
- Coordinate lock-sensitive cases with explicit barriers and observed PostgreSQL lock waits, not timing sleeps.
- Use bounded waits so deadlocks or unexpected lock behavior fail diagnostically.
- Assert persisted state after transactions finish: status, owner, expiry, fencing token, grant/binding/agent state, and append-only lease events.
- Keep test tenants and fixture identifiers unique so concurrently executing tests do not share rows.

## Required scenarios and current coverage

| Scenario | Required invariant | Coverage |
|---|---|---|
| Binding revocation before renewal | Renewal waits/revalidates and is denied when revocation commits first; no renewed event is appended. | Implemented |
| Agent suspension before renewal | Renewal is denied when suspension commits first; persisted agent and lease state remain consistent. | Implemented |
| Claim vs binding revocation | Revocation-first denies a claim; a claim completed before revocation cannot renew after revocation commits. | Implemented |
| Grant revocation/version change | A revoked or version-mismatched grant cannot renew a lease or be reclaimed after expiry. | Implemented |
| Competing claims | At most one worker claims one expired execution; persisted owner/token and acquisition events match the winner. | Implemented |
| Stale fencing token | Reclaim increments the token; the old owner/token cannot renew. | Implemented |
| Concurrent renewals | Two renewals using the same live owner/token serialize on the intent row; both succeed, and both append renewal events. | Implemented |

The PostgreSQL CI job sets `DATABASE_URL` and invokes the concurrency module against its PostgreSQL 16 service. The module currently contains seven integration tests.

## Lock-order review

The multi-row lock order used by renewal and authenticated dispatch is consistent: authority rows precede the execution-intent row. Intent creation follows the same relative order for the rows it touches. Claim and expired-dispatch recovery lock only the execution-intent row; they do not subsequently wait for authority-row locks, avoiding a reverse-order cycle in those paths.

The current agent repository's grant-revocation method locks and updates the grant row but does not proactively cancel all existing pending/leased intents. The new eligibility and renewal checks prevent revoked work from being newly claimed/reclaimed or renewed, and dispatch independently denies it. Proactive cancellation and fencing of existing pending/leased intents remains a separate lifecycle-hardening follow-up. Agent suspension and invocation-binding revocation are currently represented by direct row updates in the concurrency tests; this review does not claim a unified multi-row cancellation writer for those operations.

## Acceptance criteria

1. Every scenario in the coverage table passes against PostgreSQL.
2. Lock-sensitive tests use barriers or observed database lock state, not timing sleeps.
3. Tests assert persisted lease state and append-only event counts.
4. The exact final PR head passes the full applicable workflow set.
5. CI evidence is updated only for the exact tested commit.
6. PR remains draft/unmerged until separately reviewed and explicitly approved.

## Limitations

Passing CI demonstrates only the listed cases on the configured CI PostgreSQL environment. It is not a production deployment, formal verification, independent security assessment, or proof that all concurrency races are eliminated. No confirmed authorization bypass is asserted.
