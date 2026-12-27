# Production Tenant Assertion v1 API Contract

**Status:** design contract for implementation; not a production migration or authorization to grant runtime privileges.

## 1. Purpose and boundary

This contract defines the first production implementation slice after the fixture and SQLx decoder work. It connects database-issued transaction context to trusted Ed25519 verification without treating fixture SQL as production code.

The implementation MUST use a dedicated PostgreSQL connection and one explicit top-level READ COMMITTED transaction from challenge issuance through broker signing, trusted verification, authority evaluation, audit/outbox writes, protected work, and commit/rollback. The runtime MUST NOT acquire a pool connection separately for individual steps, use transaction pooling, or silently retry a failed transaction.

This contract does not authorize production DDL, grants, deployment, merge, or release. Those remain separate gates.

## 2. Runtime transaction API

The runtime-facing orchestration MUST have one transaction-owning entry point with the following conceptual stages:

1. Acquire one dedicated connection from the PostgreSQL pool under a bounded acquisition deadline.
2. Begin an explicit top-level READ COMMITTED transaction.
3. Generate exactly 32 bytes of CSPRNG challenge nonce material using the existing non-cloneable, zeroizing `ChallengeMaterial` boundary. Retain raw nonce only in process memory for this request.
4. Call the protected production challenge-issue function on this transaction. Supply only the SHA-256 digest and server-established issuer/audience/operation context. The function derives backend PID, top-level `xid8`, and issue/expiry timestamps from PostgreSQL.
5. Bind the returned database context into Tenant Assertion v1 claims. The broker receives the raw nonce exactly once together with the minimal challenge context and validated broker request context; it MUST NOT receive or choose the database PID, transaction ID, tenant, subject, actor class, authorization epoch, or operation scope as caller-controlled overrides.
6. Await the broker response while retaining the same connection and open transaction. Enforce finite broker, statement, transaction, idle-in-transaction, and pool deadlines. On timeout, cancellation, or broker error, roll back and discard the challenge material.
7. Call the protected production verification/consume function on the same transaction, passing the original signed payload bytes, detached signature, and the nonce digest. Do not reconstruct signed bytes from parsed claims.
8. Use only the verified, database-returned claims/identity result for subsequent authority evaluation, binding, audit/outbox, and protected work, all on the same transaction.
9. Commit once after all required effects succeed. On every failure, explicitly roll back where possible, release the connection, and never reuse the old assertion/challenge on retry.

The transaction-owning API MUST accept a dedicated connection/transaction capability, not a `PgPool` argument that permits accidental reacquisition mid-flow. Any helper used inside the flow MUST borrow the existing transaction/connection.

## 3. Protected database API responsibilities

The production database surface is limited to narrowly scoped, fixed-search-path SECURITY DEFINER entry points owned by a non-login identity owner. Runtime roles receive EXECUTE only on reviewed entry points and no direct table, sequence, or raw cryptographic primitive privileges.

### 3.1 Challenge issuance

The protected issue function MUST:

- Accept the 32-byte SHA-256 nonce digest, exact server-established issuer/audience context, and only other explicitly approved operation-binding inputs.
- Reject null, malformed, oversized, or non-canonical inputs.
- Insert the digest-only challenge row inside the caller's current explicit transaction.
- Derive `clock_timestamp()`, `pg_backend_pid()`, and `pg_current_xact_id()` in PostgreSQL; persist PID and `xid8` without lossy conversion.
- Return an opaque challenge handle, exact issue/expiry instants, PID, and `xid8` in a representation that the SQLx adapter can decode losslessly.
- Return no raw nonce, private key, or trusted public-key bytes.
- Never commit, start a nested transaction, or perform authority/audit/outbox side effects.
- Enforce a TTL no greater than 60 seconds; production timeout values remain subject to benchmark and approval.

The application generates raw nonce material; PostgreSQL stores only its digest. Raw nonce must never be persisted, logged, or included in audit/outbox data.

### 3.2 Trusted verification and challenge consumption

A single protected verification/consume entry point MUST perform the following in this order, within the caller's still-open transaction:

1. Parse the original payload with the strict Tenant Assertion v1 parser. All extracted fields are untrusted selectors until signature verification succeeds.
2. Extract exact issuer, key ID, and audience selectors and resolve exactly one eligible immutable trust-anchor revision using the canonical registry resolver. Preserve the registry scope/revision locks through the top-level transaction.
3. Verify the detached Ed25519 signature against the exact original payload bytes and resolved public key. The runtime role must not be able to call a caller-key verifier directly.
4. Validate all signed protocol claims, including nonce, PID, top-level `xid8`, issue/expiry, tenant, subject, actor class, authorization epoch, and operation scope against the relevant trusted/database/broker context. Reject malformed or non-canonical encodings.
5. Independently compare signed PID and `xid8` to live PostgreSQL values and to the values recorded at challenge issuance. Do not trust caller-provided transaction identifiers.
6. Consume the challenge by digest, issuer, and audience only after successful signature and claim validation. The consume operation locks the challenge row, evaluates expiry using database time after the lock, and confirms same backend and top-level transaction.
7. Return a minimal verified-claims result, including the resolved trust-anchor identifier/version and a digest of the exact signed bytes. Never return the trust-anchor public key or raw nonce.

The function MUST fail closed on missing, revoked, expired, overlapping/ambiguous, or wrong-scope anchors; invalid signature; altered payload; wrong issuer/audience; stale PID/`xid8`; challenge mismatch, expiry, or replay; and any transaction-context mismatch.

The function MUST NOT commit. Challenge consumption, verified binding, authority, audit/outbox, and protected work must remain atomic in the caller's transaction.

## 4. Lock order and transaction invariants

The implementation MUST preserve the approved global order:

1. Trust-anchor scope and revision locks.
2. Challenge/binding identity locks.
3. Canonical authority locks.
4. Audit/outbox and protected resource locks, following the canonical authority contract.

No code path may acquire these classes in reverse order. The protected challenge issue insert is an isolated identity-state write and MUST NOT introduce a reverse lock edge or perform authority/audit side effects.

All protected functions must use fixed `search_path`, schema-qualified objects, explicit ownership, and PUBLIC revocations. Runtime must have no direct table/sequence privileges and no execute privilege on low-level caller-key verifier functions.

## 5. SQLx adapter and lossless representation

The SQLx adapter MUST decode the protected issue function's actual PostgreSQL row using the existing exact decoder contract:

- Timestamp values are projected as canonical Unix-epoch microsecond decimal text.
- `xid8` is projected as canonical decimal text and parsed directly to `u64`.
- Backend PID is a positive PostgreSQL integer converted with checked conversion.
- No floating point, signed-bigint cast, JavaScript number, or lossy intermediate representation is permitted.

The existing `decode_issued_challenge_row` module is only a row decoder. The live PostgreSQL test in PR #309 proves decoder behavior against live values; it does not prove production issuance, signing, verification, challenge consumption, or connection pinning across the broker roundtrip.

## 6. Failure, rollback, retry, and resource controls

- Any broker failure, timeout, cancellation, invalid signature, failed claim check, challenge failure, authority denial, audit/outbox failure, or protected-work failure MUST abort the transaction.
- Rollback discards the challenge and every transaction-bound effect. Retry MUST acquire a new transaction and generate a fresh nonce, digest, challenge, database context, and signature.
- A committed challenge is consumed permanently; replay fails.
- An ambiguous network/commit outcome MUST NOT trigger blind assertion replay. A separate idempotent operation-status design is required before production rollout.
- The broker roundtrip occurs while a database transaction is open. Benchmark it and set evidence-based finite limits for pool acquisition, statement execution, total transaction, idle-in-transaction, broker request, cancellation, and backend termination. No concrete production timeout numbers are approved here.
- Apply bounded concurrency and rate limiting to prevent pinned-transaction exhaustion.
- Telemetry may record duration and failure classifications, but never raw nonce, private key, full signed payload, or sensitive assertion claims.

## 7. Required implementation sequence

1. Implement production-owned challenge and trust-anchor schema/functions in a separately reviewed production migration; do not copy fixture SQL blindly.
2. Implement and test the protected challenge issue function and non-owner privilege boundary.
3. Implement strict trusted verification/consume using canonical registry resolution and original-byte signature verification.
4. Implement the runtime transaction-owning orchestration and broker adapter with bounded deadlines and explicit rollback.
5. Integrate verified identity with canonical authority, audit/outbox, and protected work under the approved lock order.
6. Run the complete PostgreSQL 16/17 adversarial acceptance matrix under a non-owner, non-superuser, non-`BYPASSRLS` runtime role.

## 8. Acceptance criteria

The production integration is not complete until tests prove:

- The same pinned backend and top-level transaction persist across issuance, broker roundtrip, verification, authority, audit/outbox, and protected work.
- The runtime cannot directly read or mutate challenge/trust-anchor tables or invoke raw verifier primitives.
- Only digest material is stored; raw nonce is returned once and never logged.
- Original signed bytes are verified against exactly one locked trusted anchor.
- Every signed claim is validated against trusted context, including nonce, issuer, audience, PID, `xid8`, tenant, subject, actor class, epoch, and operation scope.
- Invalid signatures, altered bytes, malformed claims, wrong scope, stale transaction context, expiry, replay, and concurrent replay fail closed.
- Rollback discards challenge and all dependent effects; retry uses fresh challenge material and signature.
- Successful challenge consumption, identity binding, authority, audit/outbox, and protected work commit atomically.
- Cancellation, broker timeout, connection loss, backend termination, and pool reuse cannot transfer transaction identity.
- PostgreSQL 16 and 17 pass the same adversarial suite under the restricted runtime role.

Until these criteria pass, this is an integration design contract—not production-ready verification and not authorization for runtime grants or deployment.
