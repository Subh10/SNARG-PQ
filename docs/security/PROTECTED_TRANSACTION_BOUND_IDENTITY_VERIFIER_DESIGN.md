# Protected PostgreSQL transaction-bound identity verifier design

Status: design gate only. This document authorizes no production migration, runtime grant, deployment, or merge.

## 1. Scope and dependencies

This design is stacked on the protected-provider bootstrap and identity-owner preflight work:

- PR #257 establishes an experimental PostgreSQL Ed25519 primitive for PostgreSQL 16 and 17.
- PR #258 tests privileged provider installation, a non-public provider schema, PUBLIC execute revocation, and the protected identity-owner boundary.
- PR #259 requires the dedicated `snarg_identity_owner` role and explicit SET-only membership for the deployment migrator.

The provider remains experimental. The migration runner currently refuses to start when no approved production migrations are embedded. The canonical `snarg_control` schema remains the sole authority source. No part of this design promotes experimental `aegis_authority` SQL or the JSONB verifier.

## 2. Security objectives

The production verifier must establish a cryptographically verified identity binding to exactly one PostgreSQL backend and one top-level transaction. A request header, caller-supplied tenant or subject, session variable, custom GUC, pool metadata, caller-provided public key, or caller-asserted boolean must never establish identity.

The trust boundary is:

1. An authentication broker validates an external identity (OIDC or workload identity) and resolves the immutable issuer/subject and actor class against authoritative policy.
2. A challenge is created inside the protected operation's explicit top-level PostgreSQL transaction.
3. The broker signs a canonical Tenant Assertion v1 containing the challenge-bound transaction details and exact operation scope.
4. The database verifier obtains trust material from its protected registry, verifies the exact signed bytes through the pinned provider primitive, validates the challenge and transaction context, and creates a protected binding.
5. A canonical authority function consumes that binding, checks current tenant/principal/membership/permission state under the PR #252/#253 lock order, and records the decision/audit evidence atomically with the protected operation.

The application must keep one physical PostgreSQL connection pinned from challenge issuance through verification, authorization, protected work, and commit/rollback. Autocommit split calls and transaction-pooler configurations that cannot preserve this invariant are unsupported until a proven alternative is designed.

## 3. Roles and object ownership

### 3.1 Protected roles

- `snarg_identity_owner`: NOLOGIN, NOINHERIT, non-superuser, non-BYPASSRLS; owns the `snarg_identity` schema, trust/challenge/binding tables, and SECURITY DEFINER entry points.
- `snarg_control_owner`: owns canonical authority objects in `snarg_control`.
- `snarg_control_migrator`: LOGIN, NOINHERIT; has only non-inheriting SET-only membership in the exact owner roles required by approved migrations. It does not own protected objects and receives no direct runtime capability.
- API, broker, worker, and provisioning runtime roles: no membership in either owner role, no direct access to trust anchors/challenges/bindings, and no raw provider primitive execute privilege.
- Privileged provider bootstrap identity: installs/upgrades the superuser-only extension in a separate privileged stage. Its credentials are not available to the application or ordinary SQLx migrator.

### 3.2 Provider ownership must be proven, not assumed

The provider extension control file declares `superuser = true`. Ordinary migrator credentials cannot install or upgrade it.

The protected-provider test currently describes installing into `snarg_provider`, retaining extension ownership with the privileged bootstrap identity, and transferring the narrow verifier function to `snarg_identity_owner`. Before production use, PG16 and PG17 tests must prove PostgreSQL permits and preserves this ownership arrangement for an extension member across fresh install and upgrade. If PostgreSQL rejects the ownership transfer or extension upgrade semantics make it unstable, stop and redesign; do not weaken the role boundary or give the migrator superuser rights.

The provider schema must be non-public and schema-qualified in all verifier code. PUBLIC execute must be revoked from every provider function. Only the protected identity verifier owner may execute the raw primitive. The raw primitive accepts payload, public key, and signature; it must not be exposed to application roles and must never receive private key material.

## 4. Transaction and challenge protocol

### 4.1 Transaction invariant

The challenge is issued only after the caller starts an explicit top-level transaction on the backend that will perform the protected operation. The trusted challenge function captures:

- `pg_backend_pid()`;
- `pg_current_xact_id()` (top-level transaction ID);
- a cryptographically random 256-bit nonce;
- a server-generated opaque challenge identifier;
- the exact expected operation scope;
- issue and expiry times;
- single-use state.

The challenge is inserted by a protected function owned by `snarg_identity_owner`. The function returns only the opaque challenge handle and the data required by the authenticated broker to construct the signed assertion. The challenge record itself is not directly selectable or writable by runtime roles.

The broker signs only after independently validating the external identity and deriving issuer, subject, actor type, tenant, and allowed scope from trusted authentication and canonical policy. It is not a generic signing oracle and must not sign caller-provided identity claims.

### 4.2 Verification

The verifier entry point accepts only the signed assertion bytes, detached signature, and an opaque challenge handle. It must not accept a public key, issuer, subject, tenant, actor type, audience, permission, epoch, backend PID, or transaction ID as separate trusted arguments.

The wrapper must:

1. Parse only enough of the canonical binary envelope to obtain the key ID and challenge-bound fields; reject malformed, oversized, noncanonical, or trailing data.
2. Resolve the key ID in the protected trust-anchor registry. The registry, not the caller, supplies the public key and expected issuer/audience constraints, status, and validity interval.
3. Verify the detached Ed25519 signature over the exact original bytes `SNARG-PQ/TENANT-ASSERTION/v1\\0 || payload` using the schema-qualified provider function. Never reconstruct signed bytes from parsed fields.
4. Validate the signed issuer/audience against the registry record, and enforce key activation/retirement/expiry policy.
5. Compare the signed nonce, backend PID, top-level transaction ID, and exact operation scope with the challenge and live PostgreSQL context.
6. Enforce issue/expiry bounds using a trusted database clock and a short maximum lifetime.
7. Consume the challenge exactly once and insert a verifier-owned binding in the same transaction.
8. Fail closed on any missing key, malformed assertion, mismatch, replay, expired challenge, provider error, or unexpected database state.

Challenge consumption and binding insertion must be atomic. A failed verification must not leave a binding. A later rollback must roll back the challenge and binding changes together with the protected operation. A committed transaction permanently consumes the challenge.

### 4.3 Challenge issuance and external signing failure

Because signing occurs outside PostgreSQL, the transaction may remain open while the broker signs. This is an explicit latency and resource risk. The implementation must impose a strict transaction/statement timeout and bounded challenge lifetime, and must prove connection cleanup releases locks and pool capacity when the broker fails or times out. Do not move challenge issuance or verification to separate autocommit transactions to improve latency.

A challenge identifier is an opaque lookup handle, not an authorization credential. It must be unpredictable, scoped to the backend and transaction, and useless after commit/rollback or on another backend.

## 5. Trust-anchor registry and key lifecycle

The protected registry stores at minimum key ID, issuer, audience, public key bytes, activation state, not-before, not-after, creation metadata, and rotation/revocation metadata. Key IDs are lookup selectors only; they do not establish trust.

No private key is stored in PostgreSQL. Signing keys remain in a separately controlled broker/KMS/HSM boundary. The broker must identify the signer key and enforce key lifecycle policy. Registry updates require an explicit privileged control-plane workflow with audit evidence; ordinary API/runtime roles cannot create, rotate, revoke, or read arbitrary trust material.

Before implementation, define whether issuer/audience constraints are per-key or per-issuer, how overlapping rotation windows work, how emergency revocation propagates, and how historical decisions retain the key identifier and verification result without retaining private material. Do not invent a KMS/HSM integration or mark custody production-ready in this PR.

## 6. Binding and authority decision

A verified binding is unique to the pair (backend PID, top-level transaction ID) and records the canonical tenant/principal references, immutable actor class, exact operation scope, key ID, signed decision ID, and observed tenant authorization epoch.

The binding table is inaccessible directly to runtime roles. A narrow accessor or authority entry point, owned by the canonical authority owner or another explicitly reviewed protected owner, consumes the binding only within the same live transaction. No generic function may return arbitrary binding rows to a caller.

The current canonical authority schema has a tenant-wide `authorization_epoch`, not a membership-row version. For v1 compatibility only, the assertion's `membership_version` may represent the observed tenant authorization epoch if the broker obtains it from canonical authority state and the authority function rechecks it under the current locked epoch. It must not be described as an individual membership version. A mismatch fails closed. A future wire version should use an unambiguous field name.

The authority decision must resolve exact (issuer, subject) to `snarg_control.principals`, compare actor type to immutable principal type, verify active tenant/principal/membership, map the exact operation scope to one canonical resource/action pair, and check current role/permission state. It must acquire locks in the global order specified by PR #252/#253 and persist decision and audit evidence atomically. Prefix/wildcard scope expansion is prohibited.

The existing DDL has known trigger lock-order gaps documented by PR #253. Do not add verifier or authorization mutations that assume those gaps are fixed. The integrated implementation must either pre-acquire the complete lock set in reviewed controlled functions or revise the DDL and tests to enforce the same serialization contract.

## 7. Required schema objects (proposed, not approved DDL)

The implementation may add these objects under `snarg_identity`, subject to a reviewed migration:

- trust-anchor registry and constrained lifecycle metadata;
- challenge records with backend/xact binding, nonce digest or nonce, scope, timestamps, and consumption state;
- verified transaction bindings with backend/xact uniqueness and canonical foreign-key references where appropriate;
- narrowly scoped SECURITY DEFINER challenge issuance and assertion verification functions;
- a narrowly scoped binding-consumption interface for the canonical authority decision;
- bounded cleanup for expired challenges and historical bindings, which cannot mutate a live transaction's challenge/binding state.

Every SECURITY DEFINER function must use a fixed safe search_path, schema-qualified object references, a reviewed owner, and explicit PUBLIC EXECUTE revocation. Dynamic SQL is forbidden unless justified and safely identifier-quoted. Default privileges must prevent future accidental PUBLIC access.

Do not add a general-purpose identity setter, tenant context setter, caller-selected trust key, caller-selected actor/permission, or direct table grants.

## 8. Mandatory PostgreSQL 16/17 acceptance tests

Tests must run with distinct non-owner, non-superuser, non-BYPASSRLS runtime roles and the actual bootstrap/migrator/owner roles. At minimum prove:

1. Clean install and rerun of the approved migration; exact object ownership and ACLs.
2. Provider extension install/upgrade on PG16 and PG17; extension owner, provider schema owner, verifier function owner, PUBLIC privileges, and upgrade behavior.
3. Ordinary migrator cannot install, update, relocate, or drop the superuser-only extension.
4. Runtime and migrator cannot call the raw provider primitive; only the intended identity owner can.
5. Runtime cannot read or write trust anchors, challenge records, or bindings, nor assume either owner role.
6. Valid binary vector verifies only with matching active trust anchor and matching challenge.
7. Negative vectors: wrong key, unknown/revoked key ID, wrong issuer/audience, tenant, subject, actor type, operation scope, PID, xact ID, nonce, expiry, malformed lengths, NUL, trailing bytes, altered signature, stale authorization epoch, and unknown challenge all fail closed.
8. Replay within a transaction and reuse across transactions/backends fail.
9. Rollback removes the binding and leaves no reusable authorization state; commit consumes the challenge.
10. Connection drop, cancellation, statement timeout, broker timeout, and pool reuse cannot transfer a binding to another transaction.
11. Challenge and verification cannot run in separate autocommit transactions.
12. Authorization-first and revocation-first races pass for tenant/principal/membership/role assignment/catalogue changes, including principal membership enumeration and overlapping multi-tenant deadlock tests.
13. Audit/outbox failure rolls back the decision and corresponding protected mutation.
14. A caller cannot supply or override trust material, identity claims, actor class, tenant, permission, epoch, or binding data through SQL parameters, headers, GUCs, or session state.
15. No runtime grant is added until every preceding end-to-end test passes.

## 9. Delivery gates

- Gate A — design review: settle provider extension ownership behavior, trust-anchor lifecycle, challenge API return shape, broker signing contract, exact scope mapping, epoch semantics, and transaction duration budget.
- Gate B — protected DDL: add the `snarg_identity` schema and tables with owner/ACL assertions; no runtime grants.
- Gate C — verifier: implement challenge issuance, binary envelope checks, registry lookup, provider verification, atomic challenge consumption, and binding insertion.
- Gate D — authority integration: consume binding under canonical lock order; atomically record decision and audit/outbox.
- Gate E — adversarial acceptance: complete the PG16/17 matrix above under least-privilege roles.
- Gate F — broker integration: complete real OIDC/workload authentication, external signing, key rotation/revocation, and failure handling.
- Gate G — independent security review and release assessment.

No gate is complete merely because a document or isolated provider test passes. This design PR is documentation only and does not close any implementation gate.

## 10. Explicit non-goals

This work does not implement production OIDC, KMS/HSM key custody, immutable external audit export, complete RLS conversion, production deployment, or production runtime authorization. It does not authorize a merge, release, deployment, or privilege grant.
