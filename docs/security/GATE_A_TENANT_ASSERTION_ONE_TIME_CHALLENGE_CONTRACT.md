# Gate A Tenant Assertion One-Time Challenge Contract

Status: **proposed security contract for review**. This document specifies challenge issuance, binding, consumption, and replay behavior. It is design-only: no executable DDL, SQL functions, runtime grants, migration, deployment, merge, or release.

Parents:
- `docs/security/GATE_A_TRUST_ANCHOR_RESOLVER_LOCKING_SEMANTICS.md`
- `docs/security/GATE_A_TRUST_ANCHOR_SCOPE_SERIALIZATION_CONTRACT.md`
- `docs/security/GATE_A_TRUST_ANCHOR_VERSION_ALLOCATION_CONTRACT.md`

## 1. Security objective

A valid signed Tenant Assertion v1 must be accepted at most once for a protected transaction. Signature validity alone does not prevent replay: an attacker who obtains a previously valid signed assertion could submit the same bytes again while its signature and time window remain valid.

The challenge is a server-issued, unpredictable, single-use value. The assertion must carry the challenge value in its signed `nonce` claim. The verifier must match that claim to one pending database challenge and consume the challenge atomically in the same top-level transaction as trusted-anchor resolution, backend/transaction binding, authorization evidence, audit/outbox, and protected work.

A challenge is not an authorization decision and does not replace trust-anchor verification, actor authorization, or transaction binding.

## 2. Challenge material and representation

Proposed cryptographic properties:

- Generate challenge material using the operating system's cryptographically secure random source.
- Use 32 random bytes (256 bits) per challenge.
- Store only SHA-256 of the exact challenge bytes in the protected database; do not store the raw challenge.
- Compare the digest in constant-time in the controlled verifier where comparison occurs in application code. If comparison is performed entirely in PostgreSQL, document the primitive and its constant-time properties rather than assuming ordinary bytea equality is constant-time.
- The signed assertion's `nonce` must encode the exact challenge bytes using one canonical, versioned encoding. No trimming, Unicode normalization, case folding, alternate padding, or permissive decoder behavior.
- Challenge IDs are opaque database-generated identifiers and are not secrets. Possession of a challenge ID without the raw nonce does not satisfy verification.

The precise wire encoding must be selected against the existing Tenant Assertion v1 grammar before implementation. If the current nonce claim's encoding cannot carry 32 random bytes without changing v1 compatibility, define a separately versioned protocol extension; do not silently reinterpret existing tokens.

## 3. Challenge record contract

Candidate protected relation: `snarg_control.tenant_assertion_challenges`.

Each record represents one issuance and includes at minimum:

- database-generated challenge ID;
- 32-byte SHA-256 digest of the raw challenge;
- expected issuer and audience using exact C-collated identity semantics;
- optional expected subject/tenant only if the issuance protocol can authenticate and establish them before challenge creation; never accept them as trusted merely because the requester supplied them;
- issuance timestamp assigned by the database;
- expiry timestamp assigned by the database;
- state `pending` or `consumed`;
- consumed timestamp, top-level transaction ID (`xid8`), backend PID, and a stable authorization-decision/binding reference where available;
- minimal authenticated issuer/subject attribution for issuance only when the issuer of the challenge is independently authenticated.

Required constraints:
- unique challenge digest;
- exact 32-byte digest length;
- expiry strictly later than issuance;
- only one transition, `pending` to `consumed`;
- no reactivation, replacement of digest, extension of expiry, or deletion that would permit replay;
- no direct runtime table privileges.

The final relation must be additive and must not introduce foreign keys, triggers, cascades, or deferred constraints that create hidden edges into canonical authority tables. Any audit/outbox linkage and cleanup strategy must be reviewed against the complete lock graph.

## 4. Issuance contract

Challenge issuance occurs through a controlled interface:

1. Validate request shape and rate-limit by the independently authenticated caller/context where available.
2. Generate 32 random bytes outside SQL using a cryptographically secure random source.
3. Compute SHA-256 over the exact raw bytes.
4. Insert a pending challenge record with a database-assigned issuance instant and a short bounded expiry.
5. Return the raw challenge once to the requester using the canonical protocol encoding. Never log it, include it in audit/outbox, or persist it in plaintext.
6. Do not issue a challenge as proof that the requester is authorized for any tenant operation.

The exact TTL, rate limits, issuance authentication requirements, and whether a challenge is bound to tenant/subject at issuance remain explicit configuration/security-review decisions. The implementation must not invent a long-lived default. Challenge expiry must be no later than the assertion's accepted lifetime policy and must be enforced by database time at consumption.

## 5. Atomic consumption contract

Consumption is permitted only inside the same explicit top-level PostgreSQL transaction and on the same pinned backend that will perform the protected operation.

Required sequence, reconciled with the current trust-anchor lock prefix:

1. Parse the original signed assertion bytes with the shared strict Tenant Assertion v1 decoder; do not normalize or re-encode signed fields.
2. Obtain issuer, key ID, audience, nonce, and other claims only from the decoded signed payload.
3. Acquire the exact trust-anchor scope row lock and revision locks using the approved scope-before-revision order.
4. Verify the signature with the locked database-resolved public key and algorithm; caller-supplied keys are forbidden.
5. Locate the challenge by SHA-256 of the exact decoded nonce bytes and lock the challenge row.
6. Require exactly one challenge record, state `pending`, matching issuer/audience (and any independently established subject/tenant binding), and database time strictly before expiry.
7. Atomically change state from `pending` to `consumed`, recording database time, `pg_backend_pid()`, and `pg_current_xact_id()` from the current top-level transaction.
8. Derive backend/transaction binding internally and compare it to the assertion's signed claims; signed backend PID or transaction ID values are not proof of the current connection or transaction.
9. Continue authority evaluation, durable decision evidence, audit/outbox, and protected work without releasing any required locks or changing backend.
10. Commit all successful effects together. Any later verifier, binding, authority, audit/outbox, protected-work, cancellation, or timeout failure rolls back challenge consumption with the transaction.

Challenge consumption must be a conditional state transition, not a read-then-write check in separate transactions. A uniqueness/conditional-update invariant must ensure that at most one concurrent transaction can consume a challenge.

## 6. Replay and race semantics

### Two requests present the same assertion concurrently

- Both may verify the signature, but only one may successfully transition the challenge from pending to consumed.
- The other waits on the challenge row or loses the conditional update and fails closed as already consumed.
- The losing request must not execute protected work or leave durable authorization success evidence.

### First transaction consumes, then commits

- The challenge remains consumed permanently.
- Any later replay fails, even if the assertion's signature and exp/iat window remain valid.

### First transaction consumes, then rolls back

- The challenge consumption and all transaction-bound effects roll back together.
- A subsequent retry may consume it if it is still pending and unexpired.
- This is intentional: a rolled-back protected operation must not burn a challenge while leaving no corresponding committed result.

### Challenge expires while waiting for locks

- Expiry is evaluated using one database time instant captured after all required challenge locks have been acquired.
- A challenge that expires while the request waits must be rejected.
- Do not use a statement-start timestamp captured before a long lock wait.

### Challenge issuance races with consumption

- A challenge is not consumable until its issuance transaction commits.
- Unknown or uncommitted challenge material fails closed; the caller may retry after issuance commits.
- No fallback to caller-provided nonce state or an in-memory cache is permitted.

## 7. Lock order

The challenge lock is acquired only after trusted-anchor scope and revision locks:

1. Trust-anchor scope rows, exact bytewise tuple order.
2. Trust-anchor revision rows, ascending version within scope.
3. Challenge rows, ascending challenge ID.
4. Verified-binding rows, ascending binding ID.
5. Canonical authority rows in the established deterministic order.
6. Decision/audit/outbox effects under the separately reviewed lock graph.

Issuance that only inserts a challenge does not acquire trust-anchor or authority locks. If issuance writes audit/outbox events, its lock behavior must be separately shown not to create a reverse edge into the trust-anchor or authority prefix.

No path may lock a challenge and later request a trust-anchor scope/revision lock. Multi-challenge operations must lock challenge rows in ascending ID order; ordinary assertion verification should consume exactly one challenge.

## 8. Retention and cleanup

Consumed challenge records must remain available for the approved replay/audit retention period. Pending expired challenges may be purged only after an approved retention interval and only through a maintenance path that cannot race with a valid consumption attempt.

Cleanup must:
- use bounded batches;
- lock candidate rows and recheck expiry/state after acquiring locks;
- never delete consumed challenge evidence before its retention period;
- never cascade into authorization decisions, audit, or outbox;
- be safe under concurrent issuance, verification, backup, and restore;
- have explicit actor attribution and operational audit if the cleanup is security-significant.

Exact TTL, pending-expired retention, consumed retention, and deletion policy require an explicit data-retention decision. No cleanup worker is assumed to exist.

## 9. PostgreSQL 16/17 acceptance tests

Tests must exercise actual controlled issuance and verification interfaces under a non-owner runtime role and prove:

1. Every challenge contains 256 bits of CSPRNG output; duplicate digest insertion is rejected.
2. Raw challenge bytes are returned once and never stored, logged, or emitted to audit/outbox.
3. Canonical nonce encoding round-trips exactly; malformed, alternate, truncated, oversized, or noncanonical encodings fail closed.
4. Unknown, wrong-issuer, wrong-audience, wrong-subject (when bound), expired, and already-consumed challenges fail closed.
5. Two concurrent requests using one assertion yield at most one committed protected operation.
6. Winner commit makes all replays fail.
7. Winner rollback restores pending state and leaves no protected work, success decision, audit, or outbox residue.
8. Expiry crossing during a lock wait is evaluated using post-lock database time.
9. Challenge consumption, backend PID, and top-level `xid8` are recorded from the same pinned backend and transaction as protected work.
10. Caller-supplied backend PID/XID, tenant, subject, issuer, audience, challenge ID, or digest cannot override trusted decoded/database values.
11. Runtime roles cannot directly read, insert, update, or delete challenge rows or invoke raw privileged primitives.
12. Audit/outbox failure, cancellation, timeout, connection loss, and protected-operation failure roll back consumption atomically.
13. Pool reuse after commit/rollback does not retain challenge or identity state across borrowers.
14. Concurrent cleanup cannot delete a challenge that is being consumed or delete retained consumed evidence.
15. PostgreSQL 16 and 17 behavior is equivalent under the supported READ COMMITTED transaction contract.

Fixture-only owner-level tests do not satisfy acceptance.

## 10. Decisions still required

Before executable DDL/API:
- confirm the existing v1 nonce wire encoding or approve a protocol-versioned extension;
- approve exact challenge TTL, issuance rate limits, and issuance authentication/binding;
- approve consumed and expired-pending retention periods and cleanup authority;
- finalize challenge relation columns, constraints, indexes, and error taxonomy;
- finalize transaction API and lock ownership across verifier, challenge, binding, and authority operations;
- reconcile audit/outbox linkage and worker lock graph;
- approve least-privilege ownership, SECURITY DEFINER, fixed `search_path`, RLS, migration/recovery, and independent security review.

Gate A remains OPEN. This contract is a design proposal, not an implemented one-time challenge system or proof of replay protection.


## 11. Approved lifecycle amendment — 2026-12-27

**This section supersedes Sections 4, 6 (rollback and issuance-race semantics), and any statement above that a committed challenge survives rollback.** The approved architecture is recorded in `GATE_A_TRANSACTION_SCOPED_CHALLENGE_ADR.md`.

- Issue the challenge inside the same explicit, still-open top-level transaction and pinned backend that will perform verification, authority evaluation, and protected work.
- The database returns the minimal broker challenge response, including the raw nonce exactly once, opaque handle, issue/expiry instants, and database-derived backend PID and top-level `xid8`. Persist only the nonce SHA-256 digest.
- The broker signs those exact database-issued transaction claims together with identity and scope derived from independently validated broker context. Caller overrides are forbidden.
- Verification, trust-anchor resolution, challenge consumption, binding, authority, audit/outbox, and protected work remain in that same transaction.
- On rollback, challenge issuance and all dependent effects disappear. A retry MUST begin a new transaction and obtain a fresh challenge, nonce, PID/`xid8`, and broker signature. Rollback does not restore a pending challenge.
- On commit, the challenge remains consumed and replay fails. Concurrent attempts must yield at most one committed protected operation.
- The challenge TTL is bounded by the Tenant Assertion v1 60-second ceiling. Enforce expiry using database time after relevant locks are acquired.
- The external broker round-trip requires finite measured statement, transaction, idle-in-transaction, and broker deadlines; production values remain unapproved until benchmarked.

The former committed-preissuance flow and rollback-restores-pending behavior are retired. This amendment remains design-only; executable DDL, runtime grants, and production acceptance are separate gates.
