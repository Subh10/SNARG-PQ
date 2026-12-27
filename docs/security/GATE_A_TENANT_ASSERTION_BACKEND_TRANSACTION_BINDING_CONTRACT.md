# Gate A Tenant Assertion Backend and Top-Level Transaction Binding Contract

Status: **proposed security contract for review**. This document defines how a verified Tenant Assertion v1 is bound to the PostgreSQL backend and top-level transaction that execute protected work. It is design-only: no executable DDL, SQL functions, runtime grants, migration, deployment, merge, or release.

Parent:
- `docs/security/GATE_A_TENANT_ASSERTION_ONE_TIME_CHALLENGE_CONTRACT.md`

## 1. Security objective

A signed assertion may contain backend and transaction claims, but those signed values are statements made by the issuer. They do not prove which PostgreSQL connection or transaction is currently executing the request.

The trusted binding must be derived inside PostgreSQL from the live session and transaction, compared with the signed claims under the strict Tenant Assertion v1 decoder, and retained for the entire protected operation. The verifier must fail closed if the backend or top-level transaction changes, if the transaction is absent/invalid, or if any caller-supplied value is used in place of database-derived evidence.

Backend PID and transaction ID are binding evidence, not credentials, tenant identity, or authorization by themselves.

## 2. Authoritative values

The only authoritative values for the current execution context are obtained inside the protected PostgreSQL transaction:

- backend PID: `pg_backend_pid()`;
- top-level transaction identifier: `pg_current_xact_id()`, represented and stored as PostgreSQL `xid8`.

The binding layer must capture these values after the protected transaction has begun and from the same backend that performs trust-anchor resolution, challenge consumption, authority evaluation, audit/outbox writes, and protected work.

Do not accept backend PID, transaction ID, `xid8`, transaction start time, or binding IDs from an API request, connection-pool metadata, an application-generated UUID, a session variable, or an assertion field as authoritative current-session evidence.

The assertion's signed backend/transaction claims, when present and required by the v1 grammar, are compared against the internally derived values. They are never used to set, select, or impersonate the current backend or transaction.

## 3. Transaction ownership and lifetime

The controlled operation must execute within one explicit top-level PostgreSQL transaction on one pinned backend connection.

The transaction boundary must be owned by one reviewed transaction coordinator/interface. It must:

1. acquire a connection that remains pinned until commit or rollback;
2. begin one explicit transaction before any protected verification or mutation;
3. derive backend PID and top-level `xid8` inside that transaction;
4. execute trust-anchor resolution, signature verification, challenge consumption, binding creation/validation, authority checks, decision evidence, audit/outbox, and protected work through that same connection and transaction;
5. commit only after all required effects succeed; otherwise roll back;
6. release the connection to the pool only after the transaction has definitively committed or rolled back and transaction-local state has been cleared.

No stage may silently open an independent connection, commit an intermediate step, use autocommit for a protected sub-operation, or continue protected work after the transaction coordinator reports completion.

A nested application transaction abstraction is acceptable only if it is proven to remain within the same PostgreSQL top-level transaction and cannot commit it independently. Savepoints/subtransactions do not create a new binding identity; they remain subordinate to the same top-level transaction.

## 4. Binding record and invariant

Candidate protected relation: `snarg_control.verified_tenant_assertion_bindings`. Final naming and schema remain subject to review.

A binding record should identify, at minimum:

- database-generated opaque binding ID;
- exact assertion digest (SHA-256 of original signed assertion bytes);
- trusted trust-anchor scope and immutable revision version used for verification;
- challenge ID consumed by this assertion;
- internally derived backend PID;
- internally derived top-level `xid8`;
- database-assigned creation instant;
- the verified principal/tenant and authorization-decision reference only after their respective trusted resolution steps establish them.

The binding invariant is one verified assertion/challenge binding to one top-level transaction. A binding must not be transferable to another backend, another top-level transaction, another pool borrower, or a later request.

Do not persist raw signed assertion bytes, raw challenge bytes, private keys, or caller-supplied identity claims as trusted binding evidence. Retain only the approved digest and protocol metadata unless a separate data-protection decision authorizes more.

The binding relation must not introduce unreviewed foreign keys, triggers, cascades, or deferred constraints into canonical authority, audit, or outbox relations. Its lock placement follows the established lock prefix: trust-anchor scope, trust-anchor revisions, challenge, verified-binding, then canonical authority and decision/audit/outbox effects.

## 5. Required verification sequence

Within the single explicit top-level transaction:

1. Strictly decode the exact original signed Tenant Assertion v1 bytes. Do not normalize, trim, reorder, or re-encode signed fields.
2. Resolve the exact issuer/key-ID/audience scope and lock the eligible trust-anchor revision using the approved scope-before-revision order.
3. Verify the signature using only the public key resolved from the locked protected trust-anchor record.
4. Derive `pg_backend_pid()` and `pg_current_xact_id()` inside PostgreSQL after transaction start.
5. Compare the decoded signed backend/transaction claims to those database-derived values according to the exact v1 wire grammar and numeric representation. Reject missing, malformed, out-of-range, or unequal required claims. Never coerce through floating-point values or lossy integer conversions.
6. Match and consume the one-time challenge as specified by the challenge contract, recording the same backend PID and top-level `xid8`.
7. Create or validate the binding record using only the verified assertion digest, trusted anchor revision, consumed challenge, and database-derived execution context.
8. Perform authority checks and protected work on the same connection and top-level transaction, retaining required locks.
9. Write decision evidence and audit/outbox effects atomically with the protected operation.
10. Commit once. Any failure before commit rolls back the binding, challenge consumption, decision success evidence, audit/outbox effects, and protected work together.

The exact placement of claim comparison relative to challenge row locking must preserve the approved lock order and ensure no challenge or binding lock is taken before trust-anchor locks.

## 6. Fail-closed conditions

Reject the request and execute no protected work when any of the following applies:

- no explicit active transaction exists;
- the transaction coordinator cannot guarantee a pinned backend;
- backend PID or top-level `xid8` cannot be derived inside PostgreSQL;
- signed required backend/transaction claims are absent, malformed, ambiguous, lossy, or do not match;
- the operation attempts to continue on a different backend or top-level transaction;
- the assertion digest, trusted anchor revision, challenge, or binding is missing or inconsistent;
- a binding is presented from a different backend, transaction, assertion, challenge, or trust-anchor revision;
- transaction state is aborted, completed, or otherwise not usable;
- any required audit/outbox or protected-work step fails.

No fallback to application-provided identifiers, session settings, cached binding state, or an alternate connection is permitted.

## 7. Pooling and connection lifecycle

The supported pool mode must preserve backend pinning for the complete protected transaction. Transaction-pooling proxies may be used only if they guarantee that one server backend is retained from BEGIN through COMMIT/ROLLBACK for the entire operation and expose no path that can move statements between backends.

Session-pooling assumptions must not be implicit. If a proxy or pooler is present, document and test its exact transaction semantics.

After commit or rollback:

- clear all transaction-local identity/binding state;
- ensure no temporary/session setting can leak the prior tenant, subject, assertion digest, challenge, or binding to the next borrower;
- verify the next borrower obtains a fresh transaction identity;
- discard a connection whose transaction outcome is unknown or whose cleanup cannot be proven.

A PID may be reused by PostgreSQL over time; therefore PID alone is never a durable or globally unique binding. The pair of backend PID and top-level `xid8`, together with assertion digest, challenge, and trusted anchor revision, is the transaction-scoped evidence.

## 8. PostgreSQL 16/17 acceptance tests

Acceptance must exercise the actual controlled interface under a non-owner runtime role, not only fixture SQL or owner-level helper calls.

Required adversarial tests:

1. Valid signed claims matching database-derived PID and top-level `xid8` succeed within one transaction.
2. Caller-supplied PID/XID values cannot override the database-derived values.
3. Wrong, stale, malformed, absent, overflowed, or lossy numeric claims fail closed.
4. A valid assertion on backend A cannot be replayed on backend B.
5. A binding created in transaction X cannot be reused in transaction Y on the same backend.
6. A binding cannot cross pool borrowers, tenant contexts, or connection boundaries.
7. A connection pool and any supported proxy retain one backend from BEGIN through COMMIT/ROLLBACK.
8. A forced backend switch or transaction boundary between verification and protected work is detected and prevents the work.
9. Savepoint/subtransaction use does not change the top-level `xid8` binding or allow an independent commit.
10. Challenge consumption, binding, authority mutation, decision evidence, audit/outbox, and protected work commit atomically.
11. Rollback at each failure point leaves no durable successful binding, consumed challenge, authorization success, or protected mutation.
12. Connection loss or ambiguous commit outcome fails closed; retry behavior cannot duplicate protected work.
13. Pool reuse after commit and rollback does not leak transaction-local state.
14. Runtime roles cannot directly read or mutate binding rows or invoke raw privileged primitives.
15. PostgreSQL 16 and 17 produce equivalent results under the supported READ COMMITTED contract.

Tests must include two concurrent requests, cancellation, timeout, rollback, and pool reuse. Fixture-only evidence is not Gate A acceptance.

## 9. Decisions still required

Before executable implementation:

- confirm the exact Tenant Assertion v1 backend/transaction claim encodings, signedness, range, and required/optional semantics from the canonical protocol decoder;
- confirm whether the v1 `transaction_id` claim denotes the PostgreSQL top-level transaction identifier and how its wire representation maps losslessly to `xid8`;
- finalize binding relation schema, uniqueness constraints, indexes, and retention;
- finalize transaction coordinator API and supported pool/proxy modes;
- reconcile binding, challenge, authority, audit, and outbox lock graph;
- approve least-privilege function ownership, SECURITY DEFINER, fixed `search_path`, RLS, migration/recovery, and independent security review.

Gate A remains OPEN. This contract is a design proposal, not an implemented transaction-binding mechanism or proof of production isolation.
