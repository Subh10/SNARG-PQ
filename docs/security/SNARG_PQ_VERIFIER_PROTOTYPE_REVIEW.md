# Transaction-Bound PostgreSQL Verifier — Prototype Review

**Status:** Source review of experimental PR #179; not an independent security audit.
**Reviewed PR head:** `b137603041ea583805de97ca507b3545a4e685b5`
**Target design branch:** `security/tenant-authority-contract`
**Decision:** Retain the prototype as an isolated experiment. Do not promote its SQL into production migrations or merge PR #179.

## What the prototype demonstrates

The PostgreSQL 16 / pgsodium proof of concept has useful evidence for a narrow verifier primitive:

- Detached Ed25519 verification against a database-protected public-key registry.
- A one-time challenge associated with backend PID and top-level transaction ID.
- Atomic challenge consumption and transaction-scoped identity binding.
- RLS tenant derivation from the verified binding rather than caller-settable tenant GUCs.
- Separate runtime LOGIN roles and denial of direct access to trust, challenge, and binding tables.
- Adversarial cases for replay, cross-backend/cross-transaction use, rollback, expiry, key revocation, malformed claims, and legacy-GUC resistance.
- One PgBouncer transaction-pooling configuration tested with a single backend connection.

This is meaningful prototype evidence, not proof of production tenant isolation.

## Blocking gaps before production implementation

### 1. No authenticated broker or membership authorization

The prototype accepts a correctly signed tenant claim. It does not establish that the signer authenticated the principal, checked the principal's active membership in that tenant, or authorized the requested operation. A production broker must derive subject and actor type from validated credentials and resolve tenant membership and operation permissions from the authoritative control-plane model before signing.

### 2. Assertion lifetime conflicts with the approved decision

The tenant-authority decision record sets a target assertion lifetime of at most 60 seconds. The prototype verifier currently permits a signed assertion lifetime of up to 120 seconds. Align the verifier, broker contract, and test vectors to the stricter 60-second limit before implementation. Define clock-skew handling separately and test its boundaries.

### 3. Assertion encoding is not approved

PR #179 signs PostgreSQL JSONB textual output and requires the submitted bytes to equal that representation. The broker contract explicitly treats this as a disposable PoC encoding, not a production wire format. Select a deterministic cross-language format, specify duplicate/unknown-field behavior and integer bounds, and publish shared positive and negative vectors before broker implementation.

### 4. pgsodium is not yet a supported production dependency

The prototype uses a pinned pgsodium/libsodium verifier on PostgreSQL 16. No provider-by-provider evidence yet establishes extension availability, maintenance/lifecycle, version support, ownership/ACL behavior, or managed-database compatibility. Keep it as a candidate until the supported PostgreSQL deployment matrix is tested. Do not silently fall back to caller-supplied GUC identity or an unreviewed HMAC design.

### 5. Pooler and transaction lifecycle coverage is incomplete

The existing harness exercises one PgBouncer transaction-pooling configuration and one backend connection. Production acceptance still needs supported pooler/version/configuration coverage, concurrency, cancellation, timeout, disconnect, rollback, reset, and connection-reuse tests. The broker round trip occurs while the database transaction is open; measure connection occupancy and enforce a strict timeout.

### 6. Identity authority and existing application paths remain unconverted

The prototype schema is isolated and does not replace the existing 14 migrations or six identified Rust PgPool repository paths that still use caller-settable tenant context. The authoritative tenant/principal/membership/role schema, provisioning lifecycle, broker integration, and consistent verifier use across every RLS policy and SECURITY DEFINER entry point remain unimplemented.

### 7. Operational and assurance requirements remain open

Production key custody, overlapping rotation, emergency revocation, independent audit export, challenge/binding cleanup, live role/ACL attestation, provider operations, and independent PostgreSQL security review are not complete. CI success on the prototype does not close these gates.

## Required next implementation sequence

1. Reconcile the 60-second lifetime and freeze a deterministic assertion wire format with cross-language vectors.
2. Define and implement the broker authorization adapter against the tenant authority model: authenticated issuer/subject/actor, active membership, requested operation, and fail-closed behavior.
3. Validate the verifier primitive on each supported PostgreSQL provider and document key custody and rotation.
4. Extend the transaction/pooler harness with concurrency, cancellation, reset, timeout, and connection-loss cases.
5. Integrate one end-to-end vertical slice on an isolated branch; only then plan coherent conversion of all existing RLS and SECURITY DEFINER paths.
6. Obtain independent review of the complete database, broker, and runtime diff before any production migration or merge.

## Release disposition

- Prototype: useful experimental evidence; retain isolated.
- Production migrations: not authorized.
- PR #179: keep draft and unmerged.
- PR #175 / integration candidate: keep blocked on trusted tenant identity and remaining integration gates.
- `main`: unchanged.

This review records source-level findings only. It does not claim a live-database audit, penetration test, cryptographic certification, or production readiness.
