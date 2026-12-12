# Trust lifecycle concurrency milestone

Status: **design and implementation work in progress**. This document is a test contract, not evidence that the scenarios below are implemented or passing.

## Scope

This milestone hardens the boundary between verifier-profile lifecycle changes and authenticated workload dispatch. It is based on the integration candidate at `f821cb1e657b7a69a8a792f8bb844160ff339500`.

## Required deterministic race tests

Use PostgreSQL transactions and explicit lock/coordination barriers. Do not use timing sleeps as the synchronization mechanism.

### Revocation obtains the profile lock first

1. Start a lifecycle transaction and update the active profile to `revoked`, retaining its row lock without committing.
2. Start authenticated dispatch for an execution intent whose verifier profile is that exact profile version.
3. Commit the revocation transaction.
4. Require dispatch to re-read/observe the revoked state and reject authorization.
5. Assert the execution intent remains `leased`, no provider-attempt row exists, and no provider transport was invoked.

### Dispatch obtains the profile lock first

1. Start authenticated dispatch and pause after it has acquired the authorization-row locks, before its transaction commits the `dispatching` transition.
2. Start profile revocation and verify it cannot pass the profile lock while dispatch holds it.
3. Commit dispatch, then allow revocation to proceed.
4. Assert the documented serialization outcome: dispatch was authorized before revocation committed; revocation applies to subsequent dispatch authorizations. Do not describe this as cancelling an already-authorized dispatch.

## Additional lifecycle requirements

- Issuer disable/revocation must serialize against dispatch through the issuer row.
- Workload disable/revocation must serialize against dispatch through the workload row.
- Certificate disable/revocation must serialize against dispatch through the certificate row.
- Each operation must use a trusted, server-constructed authorization context, tenant-scoped transaction, optimistic row-version check, one-way transition rules, and an append-only audit event in the same transaction.
- Lock ordering must be consistent with dispatch: verifier profile → issuer → workload → certificate → agent → invocation binding → grant → execution intent. Lifecycle writers touching multiple entities must follow the compatible order.
- Cross-tenant operations must fail closed.
- Failed authorization must not create provider-attempt records or invoke provider transport.

## Acceptance evidence

- Tests execute against PostgreSQL, not mocks alone.
- Each race uses explicit barriers/locks and has deterministic assertions.
- CI results are recorded against the exact PR head SHA.
- Tests verify database state, audit events, provider-attempt ledger, and a transport invocation counter.
- No production PKI, deployment, cryptographic certification, or external provider operation is implied.

## Current known state

The existing verifier-profile lifecycle repository has tenant-scoped, version-checked transitions and atomic audit writes. Existing tests cover competing lifecycle writers, but the reviewed code does not yet contain the dispatch-versus-revocation race tests specified above. The issuer, workload identity, and certificate tables have lifecycle status fields and audit-event types; this milestone must not claim their full authorized lifecycle APIs exist until they are implemented and tested.

## Checklist

- [ ] Implement revocation-wins deterministic dispatch race.
- [ ] Implement dispatch-wins deterministic revocation race.
- [ ] Assert denied dispatch remains leased and produces no provider attempt/transport call.
- [ ] Implement authorized issuer lifecycle API and tests.
- [ ] Implement authorized workload lifecycle API and tests.
- [ ] Implement authorized certificate lifecycle API and tests.
- [ ] Add cross-entity revocation/dispatch serialization tests.
- [ ] Run PostgreSQL integration tests and all required CI on exact PR head.
- [ ] Complete independent security review before merge.
