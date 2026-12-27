# Gate A ADR: Transaction-Scoped Tenant Assertion Challenges

Status: **approved architecture decision** (2026-12-27). Design contract only. This ADR authorizes no production DDL, runtime grants, deployment, merge, or release.

Decision owner: SNARG-PQ project owner.  
Supersedes: the committed-challenge rollback/retry semantics in `GATE_A_TENANT_ASSERTION_ONE_TIME_CHALLENGE_CONTRACT.md` and any conflicting issuance wording in earlier Gate A planning documents.  
Related: `TRANSACTION_BOUND_IDENTITY_VERIFIER_GATE_A_DECISIONS.md`, `CANONICAL_TRANSACTION_BOUND_IDENTITY_INTEGRATION_PLAN.md`, PRs #294, #295, #298, #303, and #304.

## 1. Decision

Use **transaction-scoped challenges**. Challenge issuance, broker signing, assertion verification, challenge consumption, trusted binding creation, canonical authority evaluation, audit/outbox writes, protected work, and commit/rollback all belong to one explicit top-level PostgreSQL transaction on one pinned backend.

The challenge is created inside that transaction and is not committed independently. PostgreSQL returns the challenge material needed by the authenticated broker together with database-derived backend PID and top-level `xid8`. The broker signs those exact values and other claims derived from validated broker context. The verifier checks the signature and consumes the challenge before authorization/protected work.

A transaction rollback discards the challenge row and every transaction-bound effect. A retry MUST start a new transaction and obtain a fresh challenge and nonce. The same challenge is never restored for reuse after rollback.

## 2. Issuance contract

1. The application obtains a dedicated database connection and begins an explicit top-level transaction. Autocommit and transaction-pooling modes that can move statements between backends are prohibited for this flow.
2. A protected database entry point generates or receives only cryptographically secure 32-byte challenge material according to the reviewed CSPRNG boundary; it stores only SHA-256 of the raw nonce.
3. The database records the challenge in the current uncommitted transaction and returns a minimal canonical challenge response containing the opaque handle, raw nonce exactly once, exact issuer/audience and operation context required by the protocol, issue/expiry instants, and database-derived `pg_backend_pid()` and top-level `pg_current_xact_id()` values.
4. The broker independently validates its OIDC/workload authentication and resolves immutable identity, actor class, tenant, authorization epoch, and allowed operation scope. It MUST NOT accept caller overrides for tenant, subject, issuer, actor type, audience, permission, epoch, PID, transaction ID, nonce, decision ID, or scope.
5. The broker signs the canonical binary Tenant Assertion v1 bytes, binding the exact database-issued nonce, backend PID, and `xid8`. It returns the signed bytes and detached signature to the same application transaction.
6. The verifier resolves and locks the protected trust anchor, verifies the exact original signed bytes, checks time and scope, locks and consumes the matching challenge, and independently compares the signed PID/`xid8` to the live database context. Caller-supplied values never establish connection or transaction identity.
7. The trusted binding, authority decision, audit/outbox effects, and protected operation remain in the same transaction. Commit makes the challenge consumed and the effects durable together.

The database must fail closed if the connection, backend PID, top-level transaction, challenge handle, or transaction state changes at any point.

## 3. Rollback, retry, replay, and concurrency

- **Rollback:** challenge issuance, challenge consumption, verified binding, authority decision, audit/outbox, and protected work all roll back. No pending challenge survives.
- **Retry:** begin a new top-level transaction, obtain a new challenge/nonce and fresh database PID/`xid8`, and obtain a new broker signature. Reusing the previous assertion or challenge is forbidden.
- **Commit:** the challenge remains consumed. Any later replay fails, including on the same backend.
- **Concurrent use:** at most one transaction can commit a protected operation for a given challenge. Row locking/conditional state transition must serialize consumption; losers fail closed and cannot leave successful decision or protected-work residue.
- **Connection loss/cancellation/timeout:** PostgreSQL rollback semantics discard the uncommitted challenge and effects. The caller must not assume the transaction outcome after an ambiguous network failure; it must resolve the operation through an idempotent, separately designed decision/status mechanism, not replay the old assertion.
- **Expiry:** enforce a short challenge lifetime no greater than the Tenant Assertion v1 60-second ceiling. Evaluate expiry using database time after relevant locks are acquired, so lock waits cannot extend validity.

## 4. Transaction-duration and broker controls

The external signing round-trip occurs while a transaction and backend are pinned. This is an intentional trade-off required by the transaction-binding security invariant. Before production use, benchmark the full issuance → broker validation/signing → verification path and set finite, evidence-based limits for:

- challenge TTL (strictly below or equal to the 60-second protocol ceiling);
- statement timeout and transaction timeout;
- idle-in-transaction timeout;
- broker request deadline, shorter than the database-side budget to allow clean rollback;
- pool acquisition, connection lifetime, cancellation, and backend termination behavior.

No production timeout number is approved by this ADR. Do not choose one from guesswork. Add telemetry for duration and timeout/failure classification without recording raw nonce, signed secret material, or private keys. Apply bounded concurrency and rate limits to prevent transaction-slot exhaustion. The application must always roll back and release the pinned connection on broker failure or deadline expiry.

## 5. Security and database invariants

- Store only the nonce digest; raw nonce is returned once and never persisted, logged, or written to audit/outbox.
- Challenge handle is opaque and is not sufficient to authorize.
- Challenge and assertion are bound to exact issuer, audience, operation scope, backend PID, and top-level `xid8`.
- PID and `xid8` are generated/read by PostgreSQL and compared to signed claims; never trust caller-supplied PID or transaction identifiers.
- The signed payload is verified byte-for-byte using the canonical binary Tenant Assertion v1 encoding and domain separation. Never reconstruct signed bytes from parsed claims.
- Trust-anchor scope/revision locks precede challenge consumption locks; challenge/binding identity locks precede canonical authority locks, following the approved global lock order. The issuance insert is an isolated identity-state write in the same transaction and must not perform authority/audit side effects or introduce reverse lock edges.
- No runtime direct table privileges. Only narrowly scoped, fixed-search-path protected functions may expose the challenge workflow.
- The broker is not a generic signing oracle. It signs only values derived from validated broker context and the database-issued challenge.
- Key rotation overlap continues to require distinct key IDs while Tenant Assertion v1 lacks a signed key-version claim.

## 6. Required adversarial acceptance (PostgreSQL 16 and 17)

Production implementation is not accepted until tests under a non-owner, non-superuser, non-`BYPASSRLS` runtime role prove:

1. Challenge issuance is uncommitted and visible only within the issuing top-level transaction.
2. The response carries the actual backend PID and losslessly represented top-level `xid8`; a second backend or transaction cannot use the challenge.
3. Raw nonce is returned once; only its SHA-256 digest is persisted; no logs/audit/outbox expose it.
4. Signed PID/`xid8`, nonce, issuer, audience, tenant, subject, actor class, epoch, and operation scope are checked against trusted live/database/broker context.
5. Invalid signature, stale PID, stale `xid8`, wrong scope, wrong issuer/audience, expired challenge, malformed payload, and altered bytes fail closed before protected work.
6. Successful verification, challenge consumption, binding, authority, audit/outbox, and protected operation commit atomically.
7. Rollback removes the challenge and all effects; retry requires a fresh challenge and fresh signature.
8. Committed replay fails; concurrent replay produces at most one committed operation.
9. Broker timeout, client cancellation, backend termination, connection loss, and pool reuse do not transfer identity or challenge state.
10. Lock waits cannot extend challenge expiry; the global identity-before-authority lock order has no reverse edge.
11. Runtime roles cannot read or mutate challenge/trust-anchor/binding tables or invoke raw privileged primitives.
12. PostgreSQL 16 and 17 behavior is equivalent for all supported transaction semantics.

Fixture-only owner tests and PR #304's stale-claim rejection test are useful intermediate evidence, not production acceptance.

## 7. Implementation sequence

1. Reconcile the earlier challenge contract and integration plan to this ADR; explicitly remove the promise that rollback restores a pending challenge.
2. Design the protected issue API so it creates the challenge in the caller's explicit open transaction and returns only the minimal canonical broker input.
3. Integrate trusted verification, challenge consumption, PID/`xid8` comparison, and binding on the same backend/transaction.
4. Add broker signing integration and bounded timeout/telemetry controls.
5. Integrate canonical authority, durable decision evidence, audit/outbox, and protected work under the approved lock order.
6. Run the full PostgreSQL 16/17 non-owner adversarial matrix before considering runtime grants or deployment.

## 8. Explicit non-authorization

This ADR records the approved architecture only. It does not make PR #302–#304 production implementations, does not authorize production DDL or runtime grants, and does not authorize merging, deploying, or releasing. Those remain separate gates.
