# Transaction-Bound Identity and Canonical Authority Lock Reconciliation

Status: Model A selected by project owner for design reconciliation only. No production DDL, runtime grants, or authorization API is approved.

Stacked on PR #261 and the canonical authority concurrency work in PRs #252/#253. This document identifies the transaction phases, lock classes, and a contract ambiguity that must be resolved before executable verifier functions are designed.

## 1. Existing contracts

The canonical authority contract requires one explicit top-level PostgreSQL transaction at READ COMMITTED, one pinned backend from challenge through protected operation and commit/rollback, deterministic principal/tenant/membership/catalogue/tenant-state locks, fresh command snapshots after lock waits, and no runtime DML grants until real verifier-to-authority integration and adversarial PostgreSQL 16/17 tests pass.

The identity design additionally requires trust-anchor revocation serialization, single-use challenge consumption, and transaction-bound binding consumption. Identity lock classes must precede canonical authority classes whenever both are locked in one transaction.

## 2. Proposed combined lock order

1. Trust-anchor rows, ordered by (issuer, key_id, audience, record_version).
2. Challenge rows, ordered by challenge ID.
3. Verified binding rows, ordered by binding ID.
4. Principal rows, ascending principal ID.
5. Tenant rows, ascending tenant ID using deterministic bytewise ordering.
6. Membership rows, ascending membership ID.
7. Global catalogue_state singleton.
8. Catalogue source rows in deterministic primary-key order.
9. Tenant authority-state rows, ascending tenant ID.

Within each class, acquire every required row lock in deterministic order. No function may acquire an earlier class after acquiring a later class. The selected Model A permits only the explicitly enumerated preparatory identity writes below; it does not permit authority writes before the complete canonical authority lock set. This proposed combined order still requires reconciliation into PRs #252/#253 before executable implementation.

## 3. Transaction phases and lock matrix

| Phase | Required behavior | Lock/write constraints |
|---|---|---|
| External authentication | Broker validates OIDC/workload credential and derives immutable identity context. | No PostgreSQL authority mutation; no generic caller-claims signing API. |
| Challenge issuance | In the explicit top-level transaction, issue a backend/xact-bound challenge with nonce, exact requested scope, expiry, and opaque handle. | Preparatory identity state only. Must not read/lock authority rows, mutate authority epochs/catalogue state, or invoke cross-class triggers. |
| Assertion verification | Resolve trust anchor, verify exact signed bytes, compare challenge and live backend/xact/scope, enforce key lifecycle. | Lock trust anchor first, then challenge. Key revocation takes the trust-anchor lock exclusively. Consume challenge exactly once. |
| Binding establishment | Establish verifier-owned binding for this backend and top-level transaction. | Binding is identity lock class 3. Create/lock it before principal/tenant/membership/catalogue locks. No trigger from this insert may acquire canonical authority locks. |
| Canonical authority decision | Resolve principal and current tenant/membership/policy, then evaluate exact scope. | Acquire principal, tenant, membership, catalogue singleton, catalogue source, and tenant authority-state locks in canonical order. Perform fresh reads after lock waits. |
| Protected operation and evidence | Perform protected operation and persist decision/audit/outbox evidence. | Retain all locks through top-level commit/rollback. Failure rolls back operation, decision, challenge consumption, and binding. |
| Cleanup | Expire abandoned challenges and retain historical evidence under explicit retention rules. | Cleanup may not mutate a live challenge/binding for an active transaction. Use bounded batches and a separately reviewed lock protocol. |

## 4. Critical ambiguity: writes versus lock acquisition

PR #252/#253 require a controlled operation to acquire its complete relevant lock set before its first write. The identity flow necessarily creates a challenge before the broker signs and establishes a verifier binding before canonical authority evaluation. Those are writes that occur before the full canonical authority lock set is known/obtained.

This discrepancy must be resolved explicitly; it must not be silently ignored.

### Model A — selected: staged identity writes with a narrow exception

**Decision:** Model A is selected for design work. This is not approval of production DDL, SECURITY DEFINER functions, runtime grants, deployment, release, or merge.

The exception is deliberately limited to preparatory writes in the isolated identity subsystem. It covers:
1. Challenge issuance before broker signing, inserting only the backend/xact-bound challenge.
2. Challenge consumption after assertion verification, using a conditional single-use transition while the trust-anchor lock is held.
3. Verified-binding creation after successful verification and challenge consumption, before canonical authority locks are acquired.

These are identity-state writes, not canonical authority mutations. They remain in the same explicit top-level transaction and on the same pinned backend as the protected operation. They must never be committed separately.

Conditions:
- Challenge and binding tables have no trigger, FK action, or other side effect that locks or mutates canonical authority rows.
- Preparatory identity writes acquire no lock in a later class and never touch principal, tenant, membership, catalogue, tenant-state, authorization-decision, or authority-audit rows.
- Challenge/binding tables are inaccessible to application runtime roles; only narrowly owned protected functions may access them.
- Assertion verification locks the exact trust-anchor row first, then the challenge row; it checks live backend/xact/scope/expiry/key state after the locks are acquired.
- Challenge consumption is conditional and single-use. Binding creation follows successful verification and consumption, and binding identity is bound to the same backend and top-level transaction.
- The verifier/binding boundary completes before any principal, tenant, membership, catalogue, or tenant-authority-state lock is acquired.
- Every canonical authority mutation still acquires its complete canonical lock set in the approved order **before its first authority write**. The exception does not weaken this rule.
- No preparatory identity write may cause a cross-class trigger, FK cascade, audit/outbox insert, or hidden authority lock.
- All challenge, consumption, binding, protected-operation, decision, and required evidence effects remain atomic at top-level commit/rollback. Cancellation, timeout, backend termination, and pool reuse must not leave committed reusable identity state.

The blanket statement “all identity and authority locks before the first write” is therefore amended only for these three isolated preparatory identity-state writes. It is not a general permission to write early. The full combined lock order remains mandatory for lock acquisition; no later operation may request an earlier lock class.

This preserves the split verifier/authority architecture while keeping the exception auditable and testable.

### Model B — combined verifier-authorizer orchestration

Use one narrow SECURITY DEFINER orchestration boundary that verifies the assertion, locks identity and canonical authority rows in combined order, creates/consumes the binding, evaluates authorization, and authorizes the protected operation in one controlled call. This reduces the caller-visible gap but creates a larger security-critical function requiring explicit ownership, search_path, privilege, audit, cancellation, and test design. Challenge issuance remains preparatory because signing occurs outside PostgreSQL.

### Prohibited shortcuts

Never commit a binding in one transaction and authorize in another. Never release/reacquire the backend, use autocommit between phases, weaken canonical lock order, or grant runtime access to identity tables to make the flow work.

## 5. Catalogue scope mapping and epoch rules

The verifier may check that signed scope exactly matches challenge scope, but it must not perform an unlocked or prematurely locked catalogue authorization decision.

The canonical authority phase locks catalogue_state after principal, tenant, and membership rows, then locks exact catalogue source rows. It resolves the versioned scope identifier to exactly one current resource/action pair and independently checks current permission. Unknown, retired, wildcard, prefix, or ambiguous scope mappings fail closed.

The v1 assertion field membership_version remains only a compatibility carrier for the tenant-wide authorization_epoch. The authority phase rechecks the current epoch under canonical locks. It is never treated as a per-membership row version.

## 6. Key revocation and audit ordering

Verification takes a shared trust-anchor lock before checking key status and holds it through the protected transaction. Emergency revocation takes an exclusive lock on the same trust-anchor record. Verification that wins the shared lock may complete before revocation; revocation that wins first causes subsequent verification to observe revoked state and fail.

Key-management audit must not acquire a canonical authority lock and then request an earlier trust-anchor lock. The final design must state where key lifecycle audit records live and prove their insertion cannot invert the combined lock order. If audit is written to a shared canonical outbox, the required order must be explicitly tested.

## 7. Decisions required before implementation

1. Model A is selected for design work; reconcile its narrowly enumerated preparatory-write exception into PR #252/#253 and PR #260/#261.
2. Define and prove that challenge/binding tables have no triggers or FK actions with cross-class side effects.
3. Specify exact lock modes for trust-anchor verification versus revocation and challenge/binding consumption.
4. Specify key lifecycle audit storage and prove no lock inversion.
5. Confirm catalogue mapping is resolved only after canonical principal/tenant/membership locks.
6. Define rollback/cancellation behavior for every phase and prove no committed reusable identity state.
7. Complete the PG16/17 adversarial tests before executable DDL or runtime grants.

## 8. Mandatory adversarial tests

Run on PostgreSQL 16 and 17 with independent sessions and non-owner, non-superuser, non-BYPASSRLS runtime roles. Use barriers/lock handshakes, not sleeps.

- Verify-first versus key-revocation-first races.
- Challenge replay, same-transaction reuse, cross-transaction reuse, and cross-backend reuse.
- Binding establishment versus authorization and transaction rollback.
- Authorization-first versus tenant/principal/membership/role/permission revocation-first races.
- Principal membership enumeration versus concurrent provisioning.
- Catalogue scope mapping change versus authorization; only wholly old or wholly new mapping may be observed.
- Key revocation plus audit/outbox failure; both must roll back atomically.
- Broker timeout, client cancellation, statement timeout, backend termination, pool reuse, and connection loss at every phase.
- Prove no challenge/binding row or authorization decision survives a failed top-level transaction.
- Prove all lock acquisitions follow the combined order under overlapping multi-tenant operations.

## 9. Explicit non-goals

This reconciliation adds no SQL, migration, verifier, broker, OIDC callback/session flow, KMS/HSM integration, production runtime grant, deployment, or release. It does not authorize merge of any stacked PR. No production authorization capability exists until the combined protocol is implemented and independently reviewed.
