# Gate A Trust-Anchor Schema on the Byte-Exact Authority Baseline

Status: **design-only integration review**. This document deliberately places the trust-anchor/challenge/binding proposal on top of the byte-exact canonical migration branch. It is not executable DDL, a final SQL API, or authorization to merge, grant privileges, migrate a production database, deploy, or release.

## 1. Explicit baseline

This review branch is based on PR #276 head `01904798e5462d936b6a3fcecd6bd3aea3a70e06`, which contains the proposed canonical migration correction:

- UTF-8 database encoding requirement.
- C collation for tenant IDs, principal issuer/subject, tenant references, and audit actor identity.
- UTF-8 octet bounds: tenant ID 128, issuer 128, subject 256.
- PG16/17 tests for case distinction, NFC/NFD distinction, whitespace preservation, and octet boundaries.

The corrected migration is therefore in this branch's ancestry, unlike PR #279's original base. PR #276 remains a draft and has not been merged or rolled out.

## 2. Why this matters to trusted key resolution

The trusted verifier must compare assertion issuer, key ID, and audience against registered values byte-for-byte. It must not normalize, case-fold, trim, or rewrite URI-looking identifiers. Tenant and subject mapping must preserve the same exact identity semantics in PostgreSQL.

The corrected baseline resolves only the canonical tenant/issuer/subject storage and comparison mismatch. It does **not** by itself implement trust-anchor registration, key-ID constraints, audience registration, challenge consumption, transaction binding, or authorization.

The complete Tenant Assertion v1 identifier inventory and independent protocol conformance review remain required. Do not infer that the proposed issuer/subject limits settle key-ID or audience limits.

## 3. Trusted-verifier boundary

The existing PostgreSQL functions accepting `public_key bytea` are low-level cryptographic primitives only. They establish that a signature matches the supplied key and shared assertion decoder; they do not prove the key is registered, trusted for the issuer/audience, active, or authorized.

The production path must resolve the exact issuer/key-ID/audience tuple from protected trust-anchor state, lock the eligible lifecycle record against revocation through the top-level transaction, and verify only with the database-resolved public key. Caller-supplied public keys, anchor versions, backend PIDs, XIDs, and verification booleans are never authoritative.

Trust-anchor revisions are immutable. Rotation creates a new revision. Verification and revocation serialize on the same lifecycle row:
- Verify-first: revocation waits; the operation commits with evidence naming the exact revision or aborts completely.
- Revoke-first: a later verifier observes the committed ineligible state and fails closed.

## 4. Preparatory identity model

Retain the approved Model A phase ordering:

1. Resolve and lock the exact trust-anchor lifecycle record; verify original assertion bytes.
2. Lock and consume a single-use challenge.
3. Create a verified binding using internally derived backend PID and top-level PostgreSQL `xid8`.
4. Acquire the complete canonical authority lock set; map verified identity to principal/tenant and re-evaluate current authority.
5. Write decision evidence, audit and trigger-generated outbox event; execute protected work only on allow; commit atomically.

Challenge and binding relations must not have foreign keys, triggers, cascades, deferred constraints, or hidden function calls that reach canonical tenant/principal/authority/decision/audit/outbox tables before phase 4. Any FK to a trust-anchor revision or challenge is an implicit lock edge and must be included in catalog-driven lock tests.

A binding from another backend, another top-level transaction, or a later pooled request must fail. Signed assertion fields containing PID or transaction identifiers do not prove the current PostgreSQL session.

## 5. Canonical authority lock dependencies

The current candidate combined order remains subject to catalog-driven proof against actual FKs, unique indexes, triggers, deferred constraints, and worker operations:

1. Trust-anchor lifecycle/revision rows, ordered by exact tuple and record version.
2. Challenge rows, ordered by challenge ID.
3. Verified-binding rows, ordered by binding ID.
4. Principal rows, ascending principal ID.
5. Tenant rows, bytewise tenant ID order.
6. Membership rows, ascending membership ID.
7. Catalogue-state singleton.
8. Catalogue source rows, deterministic primary-key order.
9. Tenant authority-state rows, bytewise tenant ID order.

The existing authority migration has AFTER triggers that update tenant authority epochs and catalogue version after source writes. Controlled paths must pre-lock all trigger-updated state before the first source mutation. Principal status changes must enumerate and lock the complete affected tenant/membership set before mutating the principal. Tenant creation remains a special case because the authority-state row does not yet exist; it needs a separately proven transaction-scoped exact-tenant-ID serialization design.

The migration proves audit insertion atomically enqueues an outbox row. It does not establish an exporter/worker implementation or its lock order. Identify and inspect the actual worker before claiming that part of the lock graph is closed. If no worker exists, record it as not implemented and test its future contract separately.

## 6. Evidence and failure semantics

For verified decisions, retain the exact original signed-payload SHA-256 digest (32 bytes), protocol/algorithm metadata, exact trust-anchor revision, and internally captured top-level XID. Do not retain the full assertion by default. Historical decisions without verifier evidence remain explicitly `legacy_unverified`; never fabricate evidence during backfill.

A successfully verified policy denial may commit a durable denial decision and matching audit/outbox evidence, without protected work. Verifier, challenge, binding, database, audit/outbox, cancellation, timeout, or protected-operation failures abort the complete transaction with no partial state.

## 7. Mandatory unresolved implementation decisions

Do not write executable DDL until review resolves:

1. Global versus per-tuple trust-anchor version allocation and concurrent rotation serialization.
2. Complete Tenant Assertion v1 identifier inventory, byte limits, key-ID grammar enforcement, and independent conformance review.
3. Signature algorithm/key-length allow-list.
4. Challenge entropy, wire encoding, context binding, digest/pepper strategy, and maximum TTL.
5. Challenge/binding expiry and cleanup under long-running transactions and pooled connections.
6. Exact non-cyclic FK layout and single-use state transition.
7. Authenticated actor reference and stable system actor/reason-code registry compatible with the canonical audit schema.
8. Exact SQL API signatures, result/error mapping, transaction ownership, SECURITY DEFINER owner, fixed search_path, and grants.
9. Tenant-creation advisory-lock key derivation, collision semantics, and race proof.
10. Full lock graph for every mutation, cleanup, audit export, outbox worker, maintenance, and recovery path.
11. Fresh-install versus deployed-schema upgrade strategy, legacy-row classification, rollback, and representative-copy test plan.
12. Independent security review.

## 8. PostgreSQL 16/17 acceptance gate

Run the actual additive migration and controlled interfaces as a non-owner least-privilege runtime role on both PostgreSQL 16 and 17. Required adversarial cases include:

- Unregistered caller-generated key; wrong issuer/audience; missing, ambiguous, pending, revoked, retired, not-yet-valid, or expired anchor.
- Caller key/version spoofing and attempts to convert low-level primitive output into trusted identity.
- Verify/revoke lock races in both winner orders; rotation and immutable historical evidence.
- Challenge double-consumption, context mismatch, expiry, cross-backend and cross-XID replay, rollback, cancellation, timeout, and pool reuse.
- Exact byte/digest vectors and exact tenant/subject lookup across case, NFC/NFD, whitespace, invalid UTF-8, embedded NUL, and octet boundaries.
- Atomic allow, committed denial, and full rollback under decision, audit, outbox, and protected-operation failure injection.
- Catalog proof that preparatory identity relations cannot reach canonical authority early.
- Tenant creation, principal revocation, membership provisioning, role binding, catalogue mutation, and exporter/worker lock races in both winner orders.
- Runtime direct-table and unapproved-function access denied.
- Capture backend PID, top-level XID, `pg_locks`, `pg_stat_activity`, blockers, SQLSTATE, and committed row state.

Fixture-only administrative DML is not sufficient.

## 9. Gate status

This branch provides a coherent **design review stack** with PR #276's byte-exact migration correction in its ancestry. It does not merge PR #276, implement the trust-anchor schema, integrate the separate PostgreSQL provider/claims implementation, or prove runtime least privilege.

Gate A remains **OPEN**. No merge, production migration, runtime grants, deployment, or release is authorized.
