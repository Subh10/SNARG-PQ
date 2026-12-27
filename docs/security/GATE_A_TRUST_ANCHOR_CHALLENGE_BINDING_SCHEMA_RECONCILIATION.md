# Gate A Trust-Anchor, Challenge, and Binding Schema Reconciliation

Status: **logical schema proposal for security review**. This document narrows the design in the parent trusted-verifier contract. It is not executable DDL, a final SQL API, or authorization to migrate, grant privileges, deploy, merge, or release.

Parent contracts:
- `docs/security/TRUSTED_TRUST_ANCHOR_RESOLUTION_CONTRACT.md`
- `docs/security/GATE_A_ADDITIVE_IDENTITY_EVIDENCE_MIGRATION_API_SPEC.md`
- Existing fresh-install baseline: `services/snarg-pq-migrator/migrations/0001_canonical_authority.sql`

## 1. Findings from the existing authority migration

The current canonical schema has no trusted-verifier, challenge, or verified-binding tables and deliberately exposes no runtime authorization/provisioning API.

The migration's current trigger behavior creates important lock edges:

| Source mutation | Current AFTER-trigger effect | Consequence |
|---|---|---|
| Tenant INSERT | Inserts `tenant_authority_state` | State row does not exist before tenant creation; cannot be pre-locked as an ordinary existing row. |
| Tenant UPDATE | Updates tenant authority state | A controlled path must lock the state row before changing the tenant source row. |
| Principal status UPDATE | Enumerates memberships, then updates their tenant authority states | Membership enumeration and all affected tenant states must be determined and locked before the principal mutation. |
| Membership INSERT/UPDATE/DELETE | Updates a tenant authority state | Tenant and authority-state rows must be pre-locked before membership mutation. |
| Membership-role INSERT/UPDATE/DELETE | Updates tenant authority state | The membership, role, tenant and authority-state lock edges must be reconciled before source mutation. |
| Role/permission/role-permission mutation | AFTER trigger updates singleton catalogue state | Catalogue state must be locked before any catalogue source mutation. |
| Audit INSERT | AFTER trigger inserts the outbox row, whose event_id references the audit row | Audit and outbox remain one atomic write; worker lock behavior must not reverse the established order. |

The principal-status trigger performs an unlocked membership enumeration inside the trigger and then updates authority-state rows. That is not itself a safe substitute for a controlled function that precomputes and locks the complete affected tenant set. Likewise, AFTER triggers cannot establish the required pre-lock order after source rows have already been changed.

The existing migration is a fresh-install baseline. This proposal does not silently define an upgrade path for any deployed database.

## 2. Proposed logical schema

Names below are descriptive candidates, not committed SQL identifiers. Types, exact constraints, indexes, partitioning, retention, cleanup, and migration compatibility remain subject to review.

### 2.1 Immutable trust-anchor revision

Candidate relation: `trust_anchor_revision`.

One row represents one immutable public-key registration revision. Candidate fields:

- `anchor_version_id`: generated immutable primary key.
- `issuer`: exact UTF-8 text, C collation, bounded by the protocol's UTF-8 octet limit.
- `key_id`: exact ASCII bytes/text, validated against the approved key-ID grammar.
- `audience`: exact UTF-8 text, C collation, bounded by the protocol's UTF-8 octet limit.
- `record_version`: positive monotonically increasing bigint within the exact issuer/key-ID/audience tuple.
- `signature_algorithm`: allow-listed protocol identifier.
- `public_key`: bytea containing the public verification key.
- `created_at`: database-generated timestamp.
- `registration_actor_ref`: non-secret attribution reference, if the approved actor model supports it.

Required uniqueness: exact issuer + key ID + audience + record version. A rotation inserts a new revision; it never overwrites the prior public key or tuple metadata. The verifier selects exactly one eligible revision using assertion issuer, key ID and audience, then uses only that row's public key. Caller-supplied public keys and versions are not accepted as authoritative inputs.

The public key is not secret. Private signing keys must never be stored in this relation.

### 2.2 Mutable lifecycle state, separate from immutable revision

Candidate relation: `trust_anchor_lifecycle`, keyed one-to-one by `anchor_version_id`.

Candidate fields:

- `anchor_version_id`: primary key and FK to the immutable revision.
- `status`: constrained lifecycle state, initially proposed as pending, active, revoked, or retired.
- `not_before`, `expires_at`: bounded validity window.
- `changed_at`: database-generated timestamp.
- `reason_code`: value from a separately approved reason-code registry.
- `changed_by`: authenticated actor reference or approved system actor reference.

The revision row remains immutable; lifecycle state is the only mutable eligibility record. Verification takes a row-level `FOR SHARE` lock on the exact lifecycle row and retains it until the enclosing transaction ends. Revocation/retirement takes `FOR UPDATE` on that same row before changing lifecycle state. This makes concurrent verifications compatible while forcing lifecycle changes to serialize against them. The exact lock mode and SQL behavior must be proven in PG16 and PG17 tests, not assumed from this prose.

A verifier must re-check status and validity after acquiring the lock. It rejects missing, duplicate/ambiguous, pending, revoked, retired, not-yet-valid, expired, or otherwise ineligible state. The binding and decision evidence record the exact immutable revision ID and version that were locked and used.

The FK from lifecycle state to immutable revision is an identity edge, not a reference to canonical tenant/principal authority. The implementation must verify the actual FK lock behavior and ensure all such edges remain within the trust-anchor phase of the global lock order.

### 2.3 One-time challenge

Candidate relation: `identity_challenge`.

Candidate fields:

- `challenge_id`: generated primary key.
- `challenge_secret_digest`: digest of a high-entropy challenge secret; do not store the reusable secret in plaintext.
- `expected_issuer`, `expected_audience`, and any required `expected_subject` or operation context, all compared byte-exactly.
- `issued_at`, `expires_at`: database-generated bounded validity.
- `consumed_at`: NULL until successful atomic consumption.
- `consumed_by_binding_id`: linkage to the resulting binding, if a non-cyclic FK design is selected.

Issuance generates the challenge inside the trusted boundary. Consumption must be a conditional, single-winner state transition performed only after successful trusted verification, within the same top-level transaction. A replay, expired challenge, context mismatch, or already-consumed challenge fails closed.

Do not put tenant, principal, membership, authority epoch, or catalogue FKs on the challenge. Those links would introduce implicit FK locks into canonical authority tables during the preparatory identity phase.

### 2.4 Verified transaction binding

Candidate relation: `verified_identity_binding`.

Candidate fields:

- `binding_id`: generated primary key.
- `challenge_id`: unique FK to the consumed challenge.
- `anchor_version_id`: FK to the exact immutable trust-anchor revision used.
- `issuer`, `subject`, `audience`, `key_id`: exact verified assertion identity bytes/values.
- `protocol_version`, `signature_algorithm`, `digest_algorithm`.
- `payload_sha256`: exactly 32 bytes, computed over the original signed payload bytes.
- `backend_pid`: internally derived PostgreSQL backend PID.
- `top_level_xid`: internally derived PostgreSQL `xid8`, captured with `pg_current_xact_id()` inside the protected top-level transaction.
- `verified_at`, `expires_at`: database-generated timestamps.

The binding is valid only when the current backend PID and current top-level XID match the stored values, the binding has not been consumed, and the same transaction is still active. A signed assertion field containing a PID or transaction identifier is not evidence of the current PostgreSQL session.

The challenge-to-binding relationship must be single-use and non-cyclic at the FK level. Prefer a unique `challenge_id` on the binding and a consumed marker on the challenge, with both updates performed atomically. Avoid mutually referencing deferred FKs unless an explicit lock-graph review proves they are necessary.

Do not add FKs from the binding to tenants, principals, memberships, authorization decisions, or authority-state rows. The verified identity is mapped to canonical principal/tenant authority only after the preparatory identity phase, under the canonical authority lock order. If durable decision evidence needs a principal or tenant reference, it is written in the later authority phase after those rows have been locked.

## 3. Model A transaction phases and lock order

The existing approved Model A direction is retained: preparatory identity writes happen before canonical authority locks. This is safe only if the preparatory relations cannot reach canonical authority rows through FKs, triggers, cascades, deferred constraints, or hidden function calls.

Proposed phases:

1. **Trust anchor:** resolve exact issuer/key-ID/audience; lock lifecycle state; read immutable revision and public key; verify original signed bytes.
2. **Challenge:** lock and conditionally consume the challenge exactly once.
3. **Binding:** create the binding with internally derived backend PID and top-level XID, exact anchor revision and exact payload digest.
4. **Canonical authority:** acquire the complete existing authority lock set in its approved order; map verified identity to principal and tenant; re-evaluate membership, roles, permissions, epochs and catalogue version.
5. **Evidence and protected work:** write decision, append-only audit and trigger-generated outbox event; execute protected work only for allow; commit all effects together.

The candidate combined lock order remains:

1. Trust-anchor lifecycle/revision rows, ordered by exact tuple and record version.
2. Challenge rows, ordered by challenge ID.
3. Verified-binding rows, ordered by binding ID.
4. Principal rows, ascending principal ID.
5. Tenant rows, bytewise tenant ID order.
6. Membership rows, ascending membership ID.
7. Catalogue-state singleton.
8. Catalogue source rows, deterministic primary-key order.
9. Tenant authority-state rows, bytewise tenant ID order.

Every code path, including revocation, challenge cleanup, binding cleanup, authority provisioning, audit export and outbox workers, must be checked against this order. A cleanup job must not lock a binding and then request a trust-anchor or authority lock if the normal path takes those locks in the opposite order.

## 4. Required FK, trigger, and implicit-lock restrictions

Before executable DDL is approved, catalog-driven tests must inspect all constraints, triggers, indexes, and function dependencies for the three preparatory relations.

Mandatory restrictions:

- No FK from challenge or binding to canonical tenant, principal, membership, role, permission, authority-state, decision, audit, or outbox tables.
- No trigger on challenge or binding that reads or mutates canonical authority tables.
- No cascading action from trust-anchor, challenge, or binding lifecycle into canonical authority tables.
- No deferred constraint trigger that runs authority work during preparatory writes.
- Any FK to immutable trust-anchor revision or challenge must be documented as an implicit row-lock edge and tested under concurrent transactions.
- Trust-anchor revocation/retirement must lock the lifecycle row before changing it.
- Challenge cleanup and binding cleanup must use a reviewed lock order and bounded batches; they must not race a live top-level transaction into accepting an expired/replayed binding.
- Runtime roles must not bypass controlled functions through direct table privileges.

The current authority migration's AFTER-trigger behavior remains a separate critical constraint: controlled authority functions must pre-lock every trigger-updated row before the first source mutation. Tenant creation remains a special path requiring a transaction-scoped exact-ID serialization design because its authority-state row does not yet exist.

## 5. Failure and atomicity rules

A successful allow transaction must commit exactly one consumed challenge, one transaction-bound binding (or a demonstrably equivalent single-use state), one verified authorization decision, one corresponding audit event, one outbox event, and the protected mutation.

A successfully verified but policy-denied request may commit a durable denial decision and matching audit/outbox evidence, but must not execute protected work.

Any verifier failure, challenge replay, binding mismatch, database error, cancellation, timeout, decision write failure, audit failure, outbox failure, or protected-operation failure aborts the entire transaction. No partial challenge consumption, binding, decision, audit, outbox, or protected mutation may remain.

The implementation must prove the distinction between a committed policy denial and an execution failure in its return/error contract.

## 6. Open decisions — deliberately not guessed

The following are not settled by this proposal:

1. Whether trust-anchor revisions use a global bigint sequence or a per-tuple monotonic version allocator, and how concurrent registration/rotation serializes.
2. The v1 wire-format bounds are fixed in `crates/snarg-pq-core/src/tenant_assertion_v1.rs`: tenant ID 128 octets, subject ID 256, issuer 128, audience 128, key ID 64, and operation scope 128; strings must be non-empty UTF-8 without NUL. PR #276 proposes the matching canonical PostgreSQL baseline (UTF-8 database, C collation, tenant 128 octets, principal issuer 128 and subject 256 octets); it is still an unmerged dependency, not an accepted production schema. The older baseline on the current default branch still has an ASCII-only tenant regex and issuer/subject limits of 512 characters, so it is incompatible with the v1 opaque UTF-8 identity contract. Trust-anchor issuer/audience columns and all controlled API validation must use the v1 octet bounds and byte-exact semantics. Treat this as a concrete migration dependency to reconcile with PR #276, not as an open choice to invent new limits.
3. Tenant Assertion v1 currently fixes algorithm identifier `1` to Ed25519 in the wire-format implementation; the provider enforces a 32-byte public key and 64-byte signature. The unresolved item is whether the database registration schema must accept only this v1 combination (recommended for v1 conformance) and how a future protocol-versioned multi-algorithm migration would be introduced. Do not treat an unimplemented algorithm as supported.
4. Exact challenge entropy, wire encoding, digest construction and issuance scope. The signed assertion lifetime is already bounded to a positive interval of at most 60 seconds; that protocol bound does not by itself determine the separate challenge TTL, which still requires an explicit decision.
5. Whether challenge secret digests use a plain cryptographic hash or a keyed construction, and where any pepper/key is held.
6. Exact challenge/binding expiry and cleanup semantics under long-running transactions and transaction-pool reuse.
7. Exact FK layout for challenge/binding and whether a binding needs a separate consumed state or can be made single-use by decision linkage.
8. Exact authenticated actor reference and reason-code registry for global trust-anchor lifecycle events under the existing non-null audit actor columns.
9. Exact SQL API signatures, result/error mapping, SECURITY DEFINER ownership, search_path and grants.
10. Tenant-creation advisory-lock key derivation and collision semantics.
11. Full path-by-path lock graph including outbox workers, audit export, maintenance and recovery.
12. Additive migration and deployed-schema upgrade compatibility, rollback and recovery.
13. Independent security review and adversarial evidence on PostgreSQL 16 and 17 under non-owner least-privilege roles.

No implementation should fill these gaps with invented system identities, arbitrary TTLs, guessed key limits, or undocumented cleanup behavior.

## 7. Acceptance matrix before DDL

On PostgreSQL 16 and 17, using the actual controlled SQL interfaces and a non-owner runtime role:

- Two verifiers can concurrently share-lock one active trust-anchor lifecycle row.
- Revocation blocks behind a verifier that acquired its lock first; verifier evidence names the exact revision used.
- A verifier arriving after committed revocation fails closed.
- Rotation creates a new immutable revision without rewriting historical evidence.
- Concurrent registration/rotation cannot allocate duplicate or non-monotonic versions.
- Missing, ambiguous, pending, revoked, retired, not-yet-valid and expired anchors all fail closed.
- Caller-supplied key/version spoofing cannot change the DB-resolved key/revision.
- Challenge double-consumption has exactly one winner.
- Challenge context mismatch, expiry, replay, rollback, cancellation and timeout leave no partial state.
- Binding replay from another backend or top-level XID fails.
- A binding cannot be converted into authority by directly invoking a low-level caller-key verifier.
- Catalog inspection proves no preparatory FK/trigger/deferred path reaches canonical authority.
- Existing principal, membership, membership-role, catalogue, tenant-creation and outbox lock races pass in both winner orders.
- Audit and outbox failure injection leaves no partial transaction effects.
- Direct table access and unapproved function execution fail for the runtime role.
- Captured evidence includes backend PID, top-level XID, pg_locks, pg_stat_activity, blocker relationships, SQLSTATE and committed row state.

## 8. Gate status

This reconciliation is a review artifact only. It narrows the candidate schema and records known lock edges, but it does not resolve the open decisions or prove the implementation.

Gate A remains **OPEN** until the controlled verifier-to-authority path, complete migration/API, least-privilege tests, concurrency/failure matrix and independent security review all pass on PostgreSQL 16 and 17.

No merge, production migration, runtime grants, deployment, or release is authorized by this document.
