# PostgreSQL Authority Concurrency Hardening — Test Plan

## Purpose

Define deterministic database-level concurrency tests for worker claims, lease renewal, authority revocation, agent deactivation, and fencing-token behavior. This document is a test plan, not evidence that the races have been exercised or that a vulnerability exists.

## Baseline

The current reference implementation is in `src/postgres_execution_repository.rs`. The claim path selects an eligible intent with `FOR UPDATE SKIP LOCKED`; its authority predicates must be reviewed alongside the transaction's later writes. The renewal path revalidates the service principal, lease owner, execution state, expiry, fencing token, active agent, and active environment-matched invocation binding. Existing tests and workflow results are not substitutes for the concurrency scenarios below.

## Deterministic test harness requirements

- Use a disposable PostgreSQL database and at least two independent connections/transactions.
- Coordinate transactions with explicit barriers (for example, test-controlled advisory locks or channels) rather than sleeps.
- Assert both possible serialization orders where applicable.
- Set bounded statement/lock timeouts so deadlocks fail quickly and diagnostically.
- Query persisted state after both transactions finish; do not infer correctness from one connection's in-memory result.
- Record SQLSTATE for expected serialization/deadlock outcomes and retry only where the repository contract explicitly permits it.

## Required scenarios

| Scenario | Transaction A | Transaction B | Required invariant |
|---|---|---|---|
| Claim vs binding revocation | Begin claim and pause after authority evaluation | Revoke the worker's invocation binding and commit | A claim may serialize before revocation, but no claim serialized after committed revocation may succeed; any pre-revocation lease must be rejected by subsequent renewal/dispatch revalidation. |
| Renewal vs binding revocation | Begin renewal and pause after binding lock/revalidation | Revoke the same binding | The operations serialize; renewal cannot commit based on a binding whose revocation committed first. |
| Renewal vs agent deactivation | Begin renewal and pause after agent lock/revalidation | Suspend/deactivate the agent | The operations serialize; renewal cannot commit based on an inactive agent whose update committed first. |
| Competing claims | Two workers attempt to claim the same eligible intent | Both execute concurrently | At most one worker owns the live lease; the fencing token increases monotonically on a later valid reclaim. |
| Stale fencing token | Worker A obtains token N; lease expires and worker B obtains N+1 | Worker A attempts renewal/update using N | Stale worker is rejected and cannot change owner, lease expiry, or execution state. |
| Renewal idempotency/concurrency | Two renewals for the same owner and token | Execute concurrently | Behavior is explicitly defined; no lost update may extend a lease beyond configured bounds or bypass current-token checks. |

## Lock-order review

Document a single global lock order for all lifecycle writers that touch agent, invocation-binding, grant, and execution-intent rows. Review claim, renewal, dispatch transition, binding revocation, agent suspension, and expired-lease recovery against that order. Tests must fail on deadlock rather than masking it with broad retries.

## Acceptance criteria

1. Each scenario above has a deterministic PostgreSQL integration test.
2. Tests assert final persisted owner, status, fencing token, lease expiry, and revocation/deactivation state.
3. No test relies solely on timing sleeps.
4. Lock ordering is documented and consistent across competing lifecycle operations.
5. Any implementation change is justified by a failing regression test and passes the relevant PostgreSQL integration suite.
6. The exact PR head receives the full applicable CI workflow set before evidence is updated.

## Current status

- Test plan added: yes.
- Deterministic race tests implemented: no.
- Concurrency behavior independently demonstrated: no.
- Confirmed authorization bypass: none established by this plan.
- Production readiness or independent security assurance: not claimed.
