# Trust lifecycle concurrency milestone

Status: **integrated implementation; all 7 exact-head workflow runs pass on PR #119 head `d60d4bf2411c2f18e092a07d1d627eba6fba16ce`, and all 7 exact-head workflow runs pass on PR #120 code-and-migration head `d498eac70de052bcfb652fc6342a8c443d0891ab`; broader lifecycle review, cross-entity race coverage, and independent security review remain**. Historical PR #113 evidence is identified separately below.

## Scope

Harden the boundary between verifier-profile, issuer, workload, and certificate lifecycle changes and authenticated workload dispatch. Baseline reviewed commit: `f821cb1e657b7a69a8a792f8bb844160ff339500`.

## Existing evidence in the baseline

The baseline already contains PostgreSQL concurrency tests in `experiments/rustls-hybrid-tls13/src/postgres_execution_repository.rs`:

- `verifier_profile_negative_dispatch_matrix_keeps_execution_leased` stages a verifier-profile revocation while dispatch is waiting on the profile row's `FOR SHARE` lock; after revocation commits, dispatch is denied and the intent remains leased.
- `concurrent_certificate_revocation_wins_before_dispatch_linearization` exercises the same revocation-wins pattern for a certificate.
- `concurrent_workload_disable_wins_before_dispatch_linearization` exercises workload disablement.
- `concurrent_workload_issuer_revocation_wins_before_dispatch_linearization` exercises issuer revocation.
- The suite also contains corresponding dispatch-denial tests for other authority rows, including grants, invocation bindings, and agent state.

These are useful database-gate tests. They stage direct SQL mutations as test fixtures; they do **not** prove that authorized issuer/workload/certificate lifecycle APIs exist. The integrated PR #119 carries the authorized issuer lifecycle API into a dispatch-first race test.

## Concurrency evidence

Use PostgreSQL transactions and explicit lock/coordination barriers rather than timing sleeps as the synchronization mechanism.

### Revocation obtains the relevant lock first

The baseline includes revocation-wins dispatch-gate tests for verifier profile, issuer, workload, and certificate. They verify that dispatch is denied when the revocation/disablement commits before dispatch authorization linearizes.

### Dispatch obtains the issuer lock first

The issuer dispatch-first test holds the later execution-intent row as a deterministic barrier, starts authenticated dispatch, verifies dispatch is waiting on that row after acquiring earlier authorization locks, and then starts authorized issuer revocation. The test verifies revocation is blocked behind dispatch's issuer `FOR SHARE` lock; releasing the intent barrier allows dispatch to commit first, after which the authorized revocation commits.

This demonstrates issuer-level dispatch-first serialization. PR #119 adds `concurrent_verifier_profile_revocation_waits_for_dispatch_linearization`, using the same deterministic execution-intent barrier and the authorized verifier-profile lifecycle API. All 7 applicable workflows passed on PR #119 exact current head `d60d4bf2411c2f18e092a07d1d627eba6fba16ce` (run IDs are recorded in `ENGINEERING_PHASE_RELEASE_READINESS.md`). Dispatch-first ordering for every lifecycle entity is not yet demonstrated.

The verified worker claim now also requires the invocation binding environment to equal the active agent environment. PR #119 adds a PostgreSQL regression case for a `production` binding attached to an agent in `test`; that mismatched service principal is denied a claim. This is claim-time environment isolation, not production worker ingress.

## Authorized lifecycle API requirements

The original PR #113 workstream introduces trusted, server-authorized lifecycle operations for:
- trust issuers: activate, disable, revoke;
- workload identities: activate, disable, revoke;
- workload certificates: activate, disable, revoke.

Each operation uses a private-field, trusted server-constructed authorization context; tenant-scoped transaction context; expected row-version checks; explicit one-way transition rules; and an append-only audit event in the same transaction. Cross-tenant operations fail closed. The API currently handles one entity per transaction; multi-entity lifecycle orchestration and its lock order need further review.

The initial API does not permit reactivation from disabled or revoked states. Certificate activation records the schema's `activated_at` timestamp. Issuer-specific schema fields are handled separately from workload/certificate fields.

## Activation eligibility checks

Issuer activation now requires the issuer validity window to contain the current database time. Certificate activation requires both the certificate and registration validity windows to contain the current database time, and requires its referenced issuer and workload to be active; the issuer validity window must also be current. PostgreSQL integration coverage rejects expired issuer activation, expired certificate activation, and certificate activation when either parent is disabled. These are activation-time checks; dispatch must continue to revalidate current trust state and certificate validity on every authorization.

## Audit atomicity

The original PR #113 implementation adds a PostgreSQL integration test that installs a test-only trigger to inject an audit insert failure during an authorized issuer activation. The lifecycle call fails and the issuer remains pending at its original row version, demonstrating that the entity update rolls back with the audit insert. The expected injected database error appears in the successful test log.

## PostgreSQL migration ordering

The integrated migration sequence is now explicit: migration 0008 reserves verifier-profile versions, migration 0009 creates the tenant-scoped model-policy registry, and migration 0010 enforces immutable workload-certificate trust identity. The PostgreSQL CI job applies both 0009 and 0010 in that order and runs their corresponding smoke/contract tests on the reconciled head.

The model-policy registry provides tenant-scoped policy identities, immutable revisions, agent bindings, audit events, and row-level security. Runtime enforcement of these model policies during agent dispatch is not implemented by this migration and remains a separate limitation.

## Provider boundary assertions

Denied dispatch should leave the intent `leased`, create no provider-attempt record, and invoke no provider transport. The dispatch gate ends at the durable `dispatching` transition; it does not itself execute provider I/O. The current experiment has no provider-attempt ledger table and no provider transport/adapter invocation boundary (the execution repository contains no provider-attempt writes or transport calls). Therefore a provider-attempt row assertion or transport invocation counter cannot truthfully be tested in this scope. The existing negative tests assert the durable intent remains `leased`; any provider-ledger/transport assertion must be added with a separately implemented provider boundary, not simulated here. No external provider call is implied by these tests.

## Acceptance evidence

- PostgreSQL integration tests, not mocks alone.
- Explicit lock/barrier coverage for revocation-first races plus issuer and verifier-profile dispatch-first serialization (including verifier-profile dispatch-first coverage).
- Exact-head CI results.
- Assertions for lifecycle state, row versions, and audit atomicity.
- Denied-dispatch intent state is asserted as `leased`; provider-attempt and transport assertions are deferred until those components exist.
- No production PKI, deployment, cryptographic certification, or external provider operation is implied.

## Checklist

- [x] Revocation-wins profile race exists in baseline PostgreSQL tests.
- [x] Revocation-wins issuer, workload, and certificate dispatch-gate tests exist in baseline PostgreSQL tests.
- [x] Add an authorized issuer dispatch-first / revocation-second serialization test.
- [x] Add an authorized lifecycle repository for issuer, workload, and certificate activate/disable/revoke operations (`postgres_workload_lifecycle.rs`).
- [x] Cover action-specific denial, cross-tenant denial, row versions, one-way transitions, certificate activation timestamp, and successful-transition audit counts.
- [x] Cover disable/revoke transitions for all entity types and a same-row concurrent-writer race with expected-row-version conflict.
- [x] Add explicit audit rollback atomicity coverage.
- [x] Require current issuer validity window for issuer activation.
- [x] Require current certificate and registration validity windows plus active, currently valid issuer and active workload for certificate activation.
- [x] Test expired issuer, expired certificate, disabled issuer parent, and disabled workload parent activation rejection.
- [x] Correct certificate activation to set the schema's `activated_at` timestamp.
- [ ] Complete a broader review of lifecycle state transitions and issuer/certificate schema-specific behavior.
- [x] Add an authorized verifier-profile dispatch-first / revocation-second serialization test (`concurrent_verifier_profile_revocation_waits_for_dispatch_linearization`).
- [ ] Broaden cross-entity lifecycle API / dispatch race coverage.
- [ ] Implement a provider-attempt ledger and provider transport boundary before adding denied-dispatch ledger/transport assertions; neither exists in this experiment.
- [x] Add explicit CI invocations for verifier-profile and workload lifecycle PostgreSQL test modules.
- [x] Run all 7 required workflows successfully on PR #119 exact head `d60d4bf2411c2f18e092a07d1d627eba6fba16ce`.
- [ ] Complete independent security review before merge.

## Historical implementation evidence (PR #113)

`PostgresWorkloadLifecycleRepository` exposes action-specific issuer, workload, and certificate lifecycle methods. It uses a private-field trusted context with per-action authorization, transaction-local tenant context, expected row-version checks, closed internal SQL identifiers/predicates, and an append-only audit event in the same transaction.

The original PR #113 PostgreSQL-backed suite covers activation of all three entity types, action-specific denial, cross-tenant denial, one-way transitions, certificate activation timestamp, disable/revoke transitions for all entity types, same-row concurrent issuer-writer conflict, row-version progression, successful-transition audit counts, audit-failure rollback, issuer dispatch-first serialization, and rejection of expired issuer/certificate records or certificates with disabled parent issuers/workloads. Its seven workflows passed on original PR #113 head `0da6ab9dee521fefe3a4ec4802b0dca6427b7dfe`.

The integrated PR #119 carries this work forward on top of the verified worker-lease API. PR #120 adds lease-renewal and policy-digest hardening in its cumulative diff. Its exact code-and-migration head `d498eac70de052bcfb652fc6342a8c443d0891ab` passed all seven applicable workflows, including PostgreSQL migration contract and bounded API fuzz campaigns (run IDs: `49198815481`, `49198815444`, `49198815443`, `49198815424`, `49198815452`, `49198815458`, `49198815445`). The PostgreSQL job applied migration 0009 and passed model-policy lifecycle/tenant-isolation and durable execution repository tests. The migration explicitly requires `pgcrypto` in `public`; deployment must provide the necessary extension-install privilege or preinstall it. These automated results do not replace review of canonical JSONB digest behavior in all application writers, lease-renewal lock ordering/races, broader lifecycle coverage, or independent security review. Keep both PRs draft and unmerged pending the outstanding review. This work does not establish production PKI operations, production deployment readiness, or independent security assurance.
