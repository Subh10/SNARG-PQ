# Gate A Additive Identity and Decision-Evidence Migration/API Specification

Status: **design specification for review**. This translates the owner-approved eight evidence defaults into an additive schema/API contract. It is not executable DDL and does not authorize production migration, grants, deployment, merge, release, or Gate A closure.

Parent baseline: services/snarg-pq-migrator/migrations/0001_canonical_authority.sql.
Related contracts: Gate A lock-graph review, transaction-bound identity model, Tenant Assertion v1 protocol and text-canonicality profile.

## 1. Non-negotiable transaction boundary

A protected operation must run through one trusted service entry point, one pinned PostgreSQL backend, and one explicit top-level transaction. Verification, challenge consumption, authority evaluation, decision evidence, audit/outbox, and protected mutation must not be split across transactions or pooled connections.

The trusted path must:
1. Validate the assertion's original bytes and protocol profile.
2. Verify its signature against the exact immutable trust-anchor tuple and record version, holding the revocation-conflicting lock through transaction end.
3. Consume a protected challenge exactly once and create a verified binding scoped to the current backend PID and top-level transaction ID.
4. Acquire the complete canonical authority lock set in the approved global order before authority-source mutations.
5. Re-evaluate principal, tenant, membership, roles, permissions, scope, authorization epoch, and catalogue version from protected database state.
6. Record the allow/deny decision and immutable verifier evidence.
7. Write the corresponding append-only audit event; the existing trigger enqueues its outbox event atomically.
8. Execute protected database work only for an allow result.
9. Commit the complete transaction.

No caller-supplied tenant, principal, membership, trust-anchor version, backend PID, transaction ID, authorization epoch, catalogue version, or verification result is authoritative. These values must be derived or checked inside the trusted boundary.

## 2. Additive data model proposal

These are logical fields and constraints, not finalized SQL DDL. Exact names and nullability must be checked against repository conventions before implementation.

### 2.1 Trust-anchor records

Represent each trust-anchor revision as immutable. Its lookup identity is the exact tuple of issuer bytes, key ID bytes, audience bytes, and monotonically increasing record version (bigint).

Rotation creates a new version/record; it does not rewrite historical decision evidence. Revocation/retirement is serialized against verification by locking the exact tuple/version. The verifier never accepts a version from caller input as authoritative.

Apply exact-byte identity rules. Do not use case folding, Unicode normalization, trimming, lossy decoding, or URI rewriting in verifier lookup.

### 2.2 Challenges and verified bindings

Challenge consumption must be single-use and protected against replay. A verified binding must be bound to:
- PostgreSQL backend PID;
- PostgreSQL top-level transaction ID (xid8);
- challenge identity;
- verified assertion/trust-anchor evidence;
- bounded expiry/validity.

A binding from another backend, another top-level transaction, a later pooled request, or a prior transaction must fail closed. Challenge/binding tables must not have triggers, foreign keys, cascades, or deferred side effects that acquire canonical authority locks before the authority lock phase. Inspect and test actual FK/index/trigger behavior before DDL approval.

### 2.3 Authorization decision evidence

Keep the existing application-level decision_id. Add an explicit evidence status distinguishing:
- legacy_unverified: historical decisions for which verifier evidence was not captured;
- verified: new decisions produced through the controlled verifier-to-authority path.

For verified decisions, record:
- top-level transaction identity as PostgreSQL xid8, captured internally using pg_current_xact_id();
- assertion protocol/version and algorithm identifiers;
- digest algorithm identifier (sha-256);
- 32-byte SHA-256 digest over the exact original signed assertion byte sequence presented to the verifier;
- immutable trust-anchor issuer, key ID, audience, and record version used by the verifier.

Do not accept a transaction ID or evidence status from application parameters. Do not index xid8 initially; add an index only after a measured query requirement. If operational evidence compares records across restored, cloned, or independent clusters, pair the XID with a separately managed stable database/cluster instance identifier; an XID alone is not globally unique.

Historical rows must not receive fabricated verifier evidence. Backfill only facts derivable truthfully from existing records. The migration must define legacy classification and enforce that new controlled-path rows cannot be marked legacy.

### 2.4 Assertion retention and minimization

Store the digest and protocol/trust-anchor metadata, not the full signed assertion, by default. Do not store private signing keys or secret material. Full-payload retention requires a separate approved data-protection decision covering necessity, encryption, key custody, access logging, retention, deletion, and export.

### 2.5 Audit and outbox linkage

Preserve the current polymorphic audit relationship:
- target_type = 'authorization_decision';
- target_id is the corresponding decision_id rendered in the established textual representation;
- audit and decision share the same trusted correlation_id.

Audit details should contain a minimal, non-secret evidence summary, not the full assertion. Do not add a direct foreign key from audit to decision unless a separate lock-graph review proves it safe and necessary. The existing audit AFTER INSERT outbox trigger remains part of the atomic transaction and must be failure-injection tested.

A successful commit must leave exactly one matching decision, one corresponding audit event, and one outbox event. A failed transaction must leave none of its challenge consumption, binding, decision, audit, outbox, or protected mutation effects.

## 3. Denial and failure semantics

The controlled API must distinguish expected policy denial from execution failure.

**Expected denial:** a well-formed, successfully verified request that fails a policy check produces a durable structured denial decision and audit/outbox evidence. The function returns a normal denial result, and the caller commits that denial evidence. Protected work is never executed.

**Execution failure:** signature/verifier errors, invalid or replayed challenge, database errors, audit/outbox errors, cancellation, timeout, or protected-operation failure abort the transaction. No partial challenge consumption, binding, decision, audit, outbox, or protected data mutation may remain.

The API/result type must make a committed denial impossible to confuse with an infrastructure failure. Test both branches, including independent forced failures of audit and outbox insertion.

## 4. Controlled API surface (logical contract)

Exact SQL function names and argument/result types are implementation details to settle during code review. These security properties are mandatory.

| Interface | Required behavior | Must not expose |
|---|---|---|
| Trusted challenge issuance | Generate a high-entropy challenge inside the trusted boundary; bind it to intended assertion context and bounded expiry | Caller-selected challenge state or reusable challenge secrets |
| Assertion verification and binding | Verify original bytes, resolve and lock exact trust-anchor version, consume challenge once, create backend/xid-bound binding | Caller-supplied verified=true, trust-anchor version, backend PID, or XID |
| Authorization decision | Derive canonical identity from verified binding; lock and re-evaluate current authority state; write allow/deny evidence | Caller-asserted tenant/principal/membership or caller-provided epochs |
| Protected operation | Execute only after an allow decision, within the same top-level transaction | A path that bypasses the authorization decision |
| Trust-anchor lifecycle | Create immutable versions and perform rotation/retirement/revocation under identity lock order; atomically audit/outbox the transition | Private key material or unauthenticated actor attribution |
| Audit/outbox export | Claim and export pending outbox records without reversing authority/audit lock order | A worker path that locks outbox then requests authority/audit locks |

All runtime access must be through narrowly scoped controlled interfaces. Runtime roles must not receive direct table privileges for trust anchors, challenges, bindings, canonical authority tables, authorization decisions, audit, or outbox. Function ownership, SECURITY DEFINER search paths, execute grants, row-security assumptions, and ownership boundaries require explicit review.

## 5. Lock-order contract

The current candidate global order, subject to complete path-by-path proof against actual FKs, unique indexes, triggers, deferred constraints, and worker operations:

1. Trust-anchor rows, ordered by immutable key tuple and record version.
2. Challenge rows, ordered by challenge ID.
3. Verified-binding rows, ordered by binding ID.
4. Principal rows, ascending principal ID.
5. Tenant rows, bytewise tenant ID order.
6. Membership rows, ascending membership ID.
7. Catalogue-state singleton.
8. Catalogue source rows in deterministic primary-key order.
9. Tenant authority-state rows, bytewise tenant ID order.

All trigger-updated rows must be pre-locked before the first source mutation. Tenant creation requires a separate transaction-scoped serialization design because its authority-state row does not yet exist; it must create the tenant and initial state atomically and cannot rely on a post-insert trigger to establish a pre-lock. Exact tenant-key-to-advisory-lock mapping, collision behavior, and same-ID concurrency semantics remain to be specified and tested before implementation.

The outbox exporter/worker must not acquire locks in reverse order. Audit actor attribution for global trust-anchor lifecycle events must satisfy the existing non-null actor issuer/subject columns using an explicit, stable, non-secret system identity only when no authenticated initiating actor exists. The exact system identity and reason-code registry remain implementation review items; no placeholder identity may be silently invented.

## 6. PostgreSQL 16/17 acceptance matrix

Apply the actual additive migration and call the actual controlled interfaces using non-owner least-privilege runtime roles on PostgreSQL 16 and 17. Admin-seeded fixture-only tests do not satisfy this gate.

Required cases:
- Exact original-byte digest vectors, including whitespace/key-order changes, invalid UTF-8, embedded NUL, and one-byte mutation.
- Protocol byte-canonicality and exact tenant/subject identity lookup under relevant collations.
- Recorded xid8 equals the active top-level transaction ID and remains stable through nested controlled functions.
- Trust-anchor verification/revocation races in both lock-winner orders; lock retained through transaction end.
- Challenge double-consumption, expiry, replay from another backend, replay in another top-level transaction, rollback, cancellation, and pool reuse.
- Atomic commit/rollback of challenge consumption, binding, decision, audit, outbox, and protected mutation.
- Durable denial with no protected operation; infrastructure failure with full rollback.
- Independently injected decision, audit, and outbox failures.
- Trigger/FK/unique-index lock edges and proof all trigger-updated rows are pre-locked before source writes.
- Tenant creation same-ID race, advisory-key collision analysis, rollback, and retry.
- Principal revocation, membership provisioning, role-binding and catalogue mutation races in both winner orders.
- Global trust-anchor lifecycle audit actor attribution and atomic outbox export.
- Runtime-role attempts to read/write protected tables directly must fail; only approved controlled functions may be executed.
- Outbox worker/exporter lock behavior included in the lock graph.

Capture backend PID, top-level XID, pg_locks, pg_stat_activity, blocker relationships, SQLSTATE, and committed row state for deterministic failure diagnosis.

## 7. Review blockers before executable migration

Resolve these in review before DDL/API implementation:
1. Exact trust-anchor, challenge, and binding table definitions, constraints, indexes, expiry and cleanup semantics.
2. Exact API names, SQL signatures, return type, exception/result mapping, and transaction ownership contract.
3. Exact actor identity and reason-code registry for global system lifecycle events under the current non-null audit schema.
4. Tenant-creation advisory-lock key derivation, collision semantics, and serialization proof.
5. Full FK, trigger, unique-index, deferred-constraint, audit/outbox-worker lock graph for every mutation path.
6. Exact least-privilege role/function ownership model, including safe SECURITY DEFINER use.
7. Additive migration compatibility, legacy-row classification, rollback/recovery, and representative-copy test plan.
8. Independent security review of implementation and adversarial test evidence.

## 8. Explicit scope boundary

This specification records the owner-approved design defaults and defines the evidence required for implementation review. It does not implement them. Gate A remains OPEN until the actual controlled path and adversarial tests pass on PostgreSQL 16 and 17 under least-privilege roles and receive independent review. No merge, production migration, runtime grants, deployment, or release is authorized by this document.
