# Trust lifecycle concurrency milestone

Status: **partially evidenced; lifecycle API implementation remains outstanding**. This document distinguishes existing PostgreSQL dispatch-gate tests from the additional authorized lifecycle work.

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
- [ ] Add PostgreSQL integration tests for lifecycle authorization, tenant isolation, optimistic row versions, one-way transitions, and atomic audit writes.
- [ ] Review lifecycle state transitions and issuer/certificate schema-specific behavior.
- [ ] Add cross-entity lifecycle API / dispatch serialization tests.
- [ ] Assert denied dispatch creates no provider-attempt row.
- [ ] Run PostgreSQL integration tests and required CI on exact PR head.
- [ ] Complete independent security review before merge.


## Implementation update (PR #113)

An initial `PostgresWorkloadLifecycleRepository` has been added. It exposes action-specific issuer, workload, and certificate lifecycle methods, uses a private-field trusted context with per-action authorization, applies tenant-local transaction context, requires the caller's expected row version, and writes the corresponding immutable audit event in the same transaction. SQL identifiers and transition predicates are selected only from closed internal enums.

This is implementation work, not yet acceptance evidence. PostgreSQL integration tests for these new APIs have not been added or run, and CI has not yet reported results for the current PR head. Keep the PR draft and unmerged. The API does not establish production PKI operations or deployment readiness.
