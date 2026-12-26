# Gate A Decision Evidence — Proposed Defaults for Owner Review

Status: **proposal only**. This document recommends defaults for the eight open decisions in the canonical decision-evidence contract. It does not approve production DDL, runtime grants, deployment, release, or merge.

This proposal is intentionally additive to the existing contract. Each item requires implementation evidence and review before Gate A can close.

## 1. Top-level transaction identity

**Recommendation:** use PostgreSQL `xid8` captured inside the protected top-level transaction via `pg_current_xact_id()`.

- Store it as evidence, not as an authorization credential.
- Capture it in the same controlled function that writes the authorization decision.
- Do not accept it from application parameters.
- Do not index it initially; add an index only if a measured query requires one.
- Pair it with a stable database/cluster instance identifier in operational evidence if records may be compared across restored, cloned, or independently operated clusters.
- Verify on PostgreSQL 16 and 17 that the recorded value equals the active top-level transaction ID and remains the same through nested function calls.

## 2. Assertion digest

**Recommendation:** SHA-256 over the exact signed assertion byte sequence presented to the verifier.

- Hash the original bytes, not parsed JSON, JSONB output, normalized text, or a reconstructed object.
- Store the digest as exactly 32 bytes in `bytea`.
- Record the digest algorithm identifier explicitly as `sha-256` for future agility.
- Conformance tests must include whitespace changes, key ordering changes, invalid UTF-8, embedded NUL, and one-byte mutations. Any byte change must change the digest; invalid payloads must be rejected before authorization.

## 3. Full assertion retention

**Recommendation:** retain the digest and protocol metadata, but do not retain the full signed assertion by default.

- This minimizes exposure of subject identifiers, scopes, and other potentially sensitive claims.
- If incident-response requirements later justify full-payload retention, require a separate data-protection decision covering encryption, key custody, access logging, retention, deletion, and export.
- Never store signing private keys or secret material in decision evidence.

## 4. Denial versus infrastructure-failure semantics

**Recommendation:** distinguish expected authorization denials from execution failures.

- A verified, well-formed request that fails a policy check should produce a durable denial decision and audit event, then return a normal structured denial result so the transaction can commit the denial evidence.
- A verifier error, database error, audit/outbox failure, cancellation, timeout, or protected-operation failure must abort and roll back the transaction.
- A denial must never execute the protected operation or write a success result.
- The API contract must make it impossible for callers to mistake a committed denial for an infrastructure failure.
- Test both paths under the least-privilege runtime role, including forced audit and outbox failures.

## 5. Trust-anchor record version

**Recommendation:** use a monotonically increasing `bigint` version assigned by the trusted lifecycle function for each immutable trust-anchor record revision.

- The verifier must lock and read the exact immutable tuple plus version.
- Rotation creates a new version/record; it must not rewrite historical evidence to point at the new key.
- Revocation/retirement must serialize against verification using the agreed trust-anchor lock.
- Never accept the record version from caller input as authoritative.

## 6. Historical rows and migration behavior

**Recommendation:** do not fabricate verifier evidence for existing decision rows.

- Add an explicit evidence status such as `legacy_unverified` for historical records that predate the verifier.
- New controlled-path decisions must use a distinct verified status and satisfy all required evidence columns.
- Backfill only facts that can be derived truthfully from existing stored data.
- The migration must be additive, reversible where practical, and tested against a representative copy before production consideration.

## 7. Audit-to-decision linkage

**Recommendation:** retain the existing polymorphic audit model using `target_type='authorization_decision'` and `target_id` equal to the decision ID, with a shared correlation ID.

- Include the decision ID and a minimal evidence summary in audit details.
- Do not add a direct foreign key until a complete lock-graph review proves it does not introduce a cycle or lock-order inversion.
- Add an integrity test that checks every committed decision has exactly one corresponding audit event and one outbox event, and that no orphan decision/audit/outbox records can arise from any injected failure.

## 8. Trust-anchor lifecycle actor attribution

**Recommendation:** record the authenticated initiating actor when one exists; otherwise use a narrowly defined system actor with an explicit reason code.

- Keep `tenant_id IS NULL` for global trust-anchor lifecycle events.
- Generate correlation IDs inside the trusted service/function boundary, not from untrusted caller claims.
- Record the immutable trust-anchor tuple, record version, transition, reason, and initiating actor attribution.
- Never include private key material.
- Verify lifecycle audit and outbox insertion are atomic with the lifecycle mutation.

## Required acceptance gate

These recommendations are not implementation evidence. Before Gate A can close, the project must:

1. Convert approved choices into a reviewed additive migration and controlled API contract.
2. Implement actual verifier-to-binding-to-authority execution on one pinned backend and one top-level transaction.
3. Execute the actual controlled functions under non-owner, least-privilege roles on PostgreSQL 16 and 17.
4. Prove lock order, challenge single-use, backend/xid binding, revocation serialization, denial semantics, atomic decision/audit/outbox behavior, and rollback under injected failures.
5. Prove runtime roles cannot directly read or mutate protected identity, authority, or evidence tables.
6. Obtain independent security review before any production grants or deployment.

**No production DDL, runtime grants, deployment, release, or merge is authorized by this proposal.**
