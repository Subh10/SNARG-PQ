# Trust lifecycle concurrency milestone

Status: **partially implemented; initial PostgreSQL lifecycle suite and exact-head CI passed; further concurrency, rollback, and independent review remain**. This document distinguishes existing PostgreSQL dispatch-gate tests from the additional authorized lifecycle work.

## Scope

Harden the boundary between verifier-profile, issuer, workload, and certificate lifecycle changes and authenticated workload dispatch. Baseline reviewed commit: `f821cb1e657b7a69a8a792f8bb844160ff339500`.

## Existing evidence in the baseline

The baseline already contains PostgreSQL concurrency tests in `experiments/rustls-hybrid-tls13/src/postgres_execution_repository.rs`:

- `verifier_profile_negative_dispatch_matrix_keeps_execution_leased` stages a verifier-profile revocation while dispatch is waiting on the profile row's `FOR SHARE` lock; after revocation commits, dispatch is denied and the intent remains leased.
- `concurrent_certificate_revocation_wins_before_dispatch_linearization` exercises the same revocation-wins pattern for a certificate.
- `concurrent_workload_disable_wins_before_dispatch_linearization` exercises workload disablement.
- `concurrent_workload_issuer_revocation_wins_before_dispatch_linearization` exercises issuer revocation.
- The suite also contains corresponding dispatch-denial tests for other authority rows, including grants, invocation bindings, and agent state.

These are useful database-gate tests. They stage direct SQL mutations as test fixtures; they do **not** prove that authorized issuer/workload/certificate lifecycle APIs exist. The dispatch-wins-first serialization case is not yet demonstrated by a deterministic pause inside the dispatch transaction.

## Remaining deterministic race coverage

Use PostgreSQL transactions and explicit lock/coordination barriers. Do not use timing sleeps as the synchronization mechanism.

### Dispatch obtains the profile lock first

Add a test-only synchronization seam at the transaction boundary (not a production request-controlled hook):

1. Start authenticated dispatch and pause after it has acquired the verifier-profile and other authorization-row locks, before committing the `dispatching` transition.
2. Start profile revocation and prove it is blocked on the profile row.
3. Allow dispatch to commit, then allow revocation to proceed.
4. Assert the serialization outcome: dispatch was authorized before revocation committed; revocation applies to subsequent dispatch authorizations. It does not cancel an already-authorized dispatch.

The seam must be compiled only for tests and must not alter production lock order or transaction behavior.

## Authorized lifecycle API requirements

Implement trusted, server-authorized lifecycle operations for:
- trust issuers: activate, disable, revoke;
- workload identities: activate, disable, revoke;
- workload certificates: activate, disable, revoke, with any re-enable path explicitly justified and constrained.

Each operation must use a private-field, trusted server-constructed authorization context; tenant-scoped transaction context; expected row-version checks; explicit one-way transition rules; and an append-only audit event in the same transaction. Cross-tenant operations must fail closed. Lifecycle writers touching multiple entities must use a lock order compatible with dispatch: verifier profile → issuer → workload → certificate → agent → invocation binding → grant → execution intent.

Do not treat the existing status columns and audit-event type constraints as a substitute for authorized lifecycle APIs.

## Provider boundary assertions

Denied dispatch must leave the intent `leased`, create no provider-attempt record, and invoke no provider transport. The current dispatch gate ends at the durable `dispatching` transition; it does not itself execute provider I/O. Tests should verify the database state and provider-attempt ledger without implying that an external provider was called.

## Acceptance evidence

- PostgreSQL integration tests, not mocks alone.
- Explicit barriers/locks for both race orderings.
- Exact-head CI results.
- Assertions for intent state, audit events, provider-attempt ledger, and transport invocation counter where a transport boundary is under test.
- No production PKI, deployment, cryptographic certification, or external provider operation is implied.

## Checklist

- [x] Revocation-wins profile race exists in baseline PostgreSQL tests.
- [x] Revocation-wins issuer, workload, and certificate dispatch-gate tests exist in baseline PostgreSQL tests.
- [ ] Add deterministic dispatch-wins profile race.
- [x] Add an initial authorized lifecycle repository for issuer, workload, and certificate activate/disable/revoke operations (`postgres_workload_lifecycle.rs`).
- [x] Add an initial PostgreSQL integration test for authorized activation, action denial, tenant isolation, row versions, one-way transitions, certificate activation timestamp, and successful-transition audit counts.
- [x] Expand PostgreSQL lifecycle tests to cover disable/revoke for all entity types and a same-row concurrent-writer race with expected-row-version conflict.
- [ ] Add explicit audit rollback atomicity coverage.
- [x] Correct certificate activation to set the schema's `activated_at` timestamp.
- [ ] Review lifecycle state transitions and issuer/certificate schema-specific behavior.
- [ ] Add cross-entity lifecycle API / dispatch serialization tests.
- [ ] Assert denied dispatch creates no provider-attempt row.
- [x] Add explicit CI invocations for verifier-profile and workload lifecycle PostgreSQL test modules.
- [x] Run PostgreSQL lifecycle integration tests and required CI on exact PR head `0035eaa8ce81b90a5f3447cb43f0be889debce05` (all seven workflow runs succeeded; lifecycle test module reported 4/4 passing). Re-run on every subsequent code change.
- [ ] Complete independent security review before merge.


## Implementation update (PR #113)

An initial `PostgresWorkloadLifecycleRepository` exposes action-specific issuer, workload, and certificate lifecycle methods. It uses a private-field trusted context with per-action authorization, transaction-local tenant context, expected row-version checks, closed internal SQL identifiers/predicates, and an append-only audit event in the same transaction. Certificate activation now records `activated_at`.

A PostgreSQL-backed test covers activation of all three entity types, action-specific denial, cross-tenant denial, one-way workload transitions, certificate activation timestamp, disable/revoke transitions for all entity types, a same-row concurrent issuer-writer race, row-version progression, and successful-transition audit counts. The workflow invokes both verifier-profile and workload lifecycle test modules explicitly. On exact head `0035eaa8ce81b90a5f3447cb43f0be889debce05`, all seven workflow runs succeeded and the workload lifecycle module reported 4/4 tests passing. A follow-up change extends this coverage with the additional transition and concurrency assertions; those new assertions require fresh exact-head CI. Explicit audit rollback atomicity and both deterministic dispatch/revocation race orderings remain outstanding. Keep the PR draft and unmerged. This work does not establish production PKI operations or deployment readiness.
