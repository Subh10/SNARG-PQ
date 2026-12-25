# Gate A — Canonical Identity and Authority Lock-Order Reconciliation

Status: proposed documentation-only reconciliation of PRs #252, #253, #262, and #264. This document does not authorize SQL, migrations, functions, grants, deployment, release, or merge. Gate A remains OPEN.

## 1. Why reconciliation is required

The canonical authority contract in PR #252 and lock-acquisition plan in PR #253 begin with principal, tenant, and membership locks. The identity design in PR #262 introduces trust-anchor, challenge, and verified-binding locks before those authority locks. These are not interchangeable sequences: a transaction that takes an authority lock and later requests an identity lock would violate the combined order.

This document establishes the ordering boundary for design review. It does not claim that the resulting graph is already proven against every PostgreSQL implicit lock edge.

## 2. Combined candidate order

For a protected transaction that uses transaction-bound identity and canonical tenant authority, the candidate order is:

1. **Trust-anchor records**, ordered by the immutable issuer/key-id/audience/record-version tuple. Acquire the revocation-conflicting lock before verification and retain it through top-level transaction end.
2. **Challenge records**, ordered by challenge identifier. Issue, consume, and cleanup paths must use the same class order; consumption is single-use and bound to the live backend and top-level transaction.
3. **Verified-binding records**, ordered by binding identifier. Create or consume the binding only within the same explicit top-level transaction; no binding may be reused on another backend or transaction.
4. **Principal rows**, ascending principal ID. Resolve immutable keys first, then lock and validate current status.
5. **Tenant rows**, deterministic bytewise tenant-ID order.
6. **Membership rows**, ascending membership ID.
7. **Global catalogue-state singleton**, when the operation depends on role/permission semantics.
8. **Catalogue source rows**, deterministic primary-key order.
9. **Tenant authority-state rows**, ascending tenant ID, pre-locked before any source mutation whose AFTER trigger updates them.

A transaction may omit classes it does not touch, but it must never acquire an earlier class after a later class. All required rows within a class must be locked in deterministic order before proceeding to the next class. The full canonical authority set must be acquired before the first canonical authority write.

## 3. Model A preparatory-write boundary

Model A remains a design direction, not production authorization to write. Its permitted preparatory identity operations are limited to challenge issuance, challenge consumption, and verified-binding creation.

Those writes must not touch canonical principal, tenant, membership, catalogue, tenant-authority-state, decision, audit, or outbox objects; must not invoke triggers or foreign keys that acquire those later lock classes; and must not commit independently. They remain in the same explicit top-level transaction and pinned backend as the protected operation.

The exception ends before the first canonical authority lock or write. Once the transaction enters the canonical authority phase, PR #252/#253's complete pre-lock requirements apply without relaxation.

## 4. Actor registry is not yet assigned a lock class

PR #264 requires trusted global system-actor attribution through a protected deployment-owned registry or equivalent. The registry's ownership, lookup/update operations, key lifecycle, uniqueness behavior, audit path, and concurrency semantics have not yet been specified sufficiently to place it safely in the numbered order above.

Therefore:
- do not implement or access a proposed actor registry from a protected transaction until its lock class and all implicit lock edges are reviewed;
- do not acquire an actor-registry lock after entering the canonical authority phase;
- define whether trusted actor resolution is completed at the trusted boundary before the transaction, or is a transaction-bound protected lookup that must be placed before authority locks;
- global actor lifecycle mutation and its audit/outbox effects require a separate complete lock graph;
- tenant-scoped service/worker operations continue to use canonical tenant principals and cannot use a global system actor as an authorization bypass.

No arbitrary request parameter, GUC, HTTP header, or caller-selected issuer/subject is trusted as actor proof. A SECURITY DEFINER function must not mistake its own effective owner identity for the original caller.

## 5. Implicit lock edges still requiring proof

The numbered order is only a candidate until every path accounts for:
- foreign-key key-share locks and referenced-row checks;
- unique-index conflicts and partial unique membership constraints;
- AFTER-trigger updates to tenant-authority-state and catalogue-state rows;
- decision-to-audit linkage, audit/outbox insertion, and outbox worker/exporter behavior;
- trust-anchor revocation, challenge expiry/cleanup, binding invalidation, and actor-registry lifecycle;
- cancellation, timeout, backend termination, rollback, and pooled-backend reuse.

All trigger-updated rows must be pre-locked before the first source write. Audit/outbox and FK effects must not introduce a reverse edge. If a path cannot prove compliance, it remains unavailable; do not work around it by granting direct runtime DML.

## 6. Required acceptance before Gate A closure

On PostgreSQL 16 and 17, against the exact canonical and identity migrations, with non-superuser least-privilege runtime roles, tests must exercise the actual controlled functions and prove:

1. Trust-anchor verification versus revocation in both winner orders, with the trust-anchor lock held through top-level transaction end.
2. Challenge issuance/consumption/replay/cleanup and verified-binding creation/reuse across backend and xid boundaries.
3. Both Model A preparatory-write paths and canonical authority paths obey the combined order without reverse acquisition.
4. Authorization-first and revocation-first outcomes for principal, tenant, membership, catalogue, and provisioning races.
5. Both winner orders for overlapping multi-tenant principal revocations and concurrent membership provisioning.
6. Exact actor attribution, including system-actor spoofing rejection and tenant service/worker isolation.
7. Decision/evidence/audit/outbox/protected mutation atomicity, including injected FK, trigger, unique-index, audit, and outbox failures.
8. Actual blocker PIDs, relevant pg_locks, backend identity, top-level xid8, SQLSTATE, committed state, and rollback state are captured.
9. Repeated deterministic schedules pass on both PostgreSQL versions against the recorded migration/schema checksum.
10. Runtime roles cannot bypass the protected functions or directly mutate identity, authority, decision, evidence, actor registry, audit, or outbox state.

Fixture-only tests remain useful primitives but do not satisfy these requirements. Documentation review and green CI do not close Gate A.

## 7. Disposition

PR #252/#253 remain the canonical authority lock contract and acquisition plan. PR #262's identity classes are a proposed prefix to those authority classes, subject to the implicit-edge proof above. PR #264's actor registry remains an explicit unresolved lock-graph dependency.

Until the combined graph, actor-registry placement, evidence representation, digest framing, and denial/failure semantics are approved and executable acceptance passes, Gate A remains OPEN. No production DDL, verifier, broker, SECURITY DEFINER API, runtime grant, deployment, release, or merge is authorized.
