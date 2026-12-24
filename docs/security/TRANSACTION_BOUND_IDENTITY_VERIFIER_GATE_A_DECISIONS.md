# Transaction-Bound Identity Verifier — Gate A Decision Record

Status: proposed design decisions for review only. This record authorizes no production DDL, runtime grants, deployment, release, or merge.

Parent design: PR #260, `PROTECTED_TRANSACTION_BOUND_IDENTITY_VERIFIER_DESIGN.md`.

## 1. Purpose and boundary

Gate A must settle the trust-anchor lifecycle, challenge API, broker signing contract, exact scope mapping, authorization-epoch semantics, and transaction-duration budget before protected DDL is written.

The PostgreSQL 16/17 provider ownership tests in PR #258 now demonstrate that the privileged bootstrap identity can retain extension ownership while the narrow verifier function is transferred to `snarg_identity_owner`, including across the tested 0.1.0-to-0.1.1 extension upgrade. This closes only the provider ownership proof. It does not prove a transaction-bound verifier or authorization service.

All decisions below are proposed implementation constraints. Any deviation requires an explicit security review and updated adversarial tests.

## 2. Trust-anchor registry lifecycle

### 2.1 Identity and uniqueness

A trust anchor is identified by the exact tuple `(issuer, key_id, audience)`. The registry must reject duplicate active records for the same tuple. Issuer, key ID, and audience are case-sensitive opaque protocol values after strict canonical validation; no URL normalization, wildcard matching, prefix matching, or implicit aliasing is permitted.

A trust-anchor record contains:
- immutable issuer, key ID, audience, and public-key bytes;
- algorithm identifier fixed to the supported assertion version (Ed25519 for v1);
- lifecycle state: `pending`, `active`, `retired`, or `revoked`;
- not-before and not-after timestamps;
- creation, activation, retirement, and revocation metadata;
- an immutable record/version identifier suitable for audit evidence.

Private keys are never stored in PostgreSQL. The broker/KMS/HSM signing boundary remains separately controlled and is not made production-ready by this design.

### 2.2 Rotation

Rotation is additive and versioned:
1. Provision a new key record as `pending` and verify its public-key fingerprint out of band.
2. Activate the new record with a bounded validity interval.
3. Permit a deliberately configured overlap during which both old and new keys may verify.
4. Retire the old key at the end of the overlap. A retired key cannot verify newly presented assertions.
5. Preserve the old public-key record and metadata for historical decision interpretation; do not silently replace key bytes under an existing `(issuer, key_id, audience)` identity.

A key ID is never reused for different public-key material within the same issuer/audience namespace.

### 2.3 Emergency revocation

Emergency revocation is immediate for new verification attempts and is terminal for that key record. A revoked key cannot be reactivated; replacement requires a new key ID and a new record. The revocation transaction must append audit evidence atomically with the state change.

The implementation must define a linearization point between verification and emergency revocation. A verifier that wins the serialization point may complete under the then-active key; a revocation that wins first must cause verification to fail. This requires a reviewed row-lock protocol and is not satisfied by an unlocked status read.

### 2.4 Historical evidence

An authorization decision records the trust-anchor record/version identifier, issuer, key ID, audience, algorithm, signed decision ID, and verification result. Historical evidence must remain interpretable after retirement or revocation. Historical records do not authorize future assertions and do not retain private material.

## 3. Challenge API and broker contract

### 3.1 Challenge issuance

The caller first opens an explicit top-level transaction on the backend that will execute the protected operation. A protected function issues a challenge bound to:
- current backend PID and top-level transaction ID;
- server-generated opaque challenge ID and 256-bit nonce;
- one exact operation-scope identifier;
- database issue and expiry timestamps;
- a single-use state.

The API returns only the opaque challenge handle and the minimal canonical challenge fields required by the broker to construct the signed assertion. It must not return table identifiers, mutable database state, or a bearer token that can be replayed on another backend or transaction.

Challenge records are not directly selectable or writable by runtime roles. A handle is lookup-only and never sufficient to authorize an operation.

### 3.2 Broker signing

The broker validates the external OIDC/workload credential independently, resolves the immutable issuer/subject and actor class, checks the canonical tenant and authorization epoch, and derives the exact allowed scope. It then signs the canonical binary assertion bytes without reconstructing or normalizing them after signing.

The broker must not expose a generic `sign(claims)` endpoint. It must not sign caller-supplied tenant, subject, issuer, actor type, audience, permission, epoch, PID, transaction ID, nonce, or scope. Those values must come from validated broker context and the database-issued challenge.

The verifier accepts only the signed assertion bytes, detached signature, and opaque challenge handle. Public key and identity claims are resolved from protected database state and the verified bytes, never from separate caller-controlled SQL parameters.

### 3.3 Time budget

The v1 assertion format permits no more than 60 seconds between signed issue and expiry. The challenge lifetime must be no longer than that protocol ceiling and should be configured more tightly based on measured broker latency and database capacity.

Before implementation, benchmark the complete challenge → broker signing → verification path and set explicit:
- maximum challenge lifetime;
- statement and transaction timeout;
- idle-in-transaction timeout;
- broker request deadline;
- pool acquisition and connection lifetime behavior.

The transaction timeout must be finite and the broker deadline must expire early enough to allow the application to roll back and release the pinned connection. Do not choose production timeout values from guesswork. Prove that broker timeout, client cancellation, backend termination, and pool reuse leave no binding or reusable challenge.

## 4. Exact operation-scope mapping

The assertion scope is an exact, versioned identifier, not a permission expression. It maps through a reviewed immutable catalogue to exactly one canonical resource/action pair in `snarg_control`.

Rules:
- exact byte-for-byte match only;
- no wildcard, prefix, regular-expression, or implicit hierarchical expansion;
- unknown or retired scope identifiers fail closed;
- scope-to-resource/action mapping changes are versioned and audited;
- the authority function independently checks the current canonical permission; a valid signature does not grant permission;
- the scope catalogue version used for the decision is recorded with the authorization evidence.

The initial implementation should support only the smallest set of operations required by a single end-to-end MVP workflow. Do not create a generic arbitrary-scope authorization API.

## 5. Authorization epoch semantics

The v1 assertion field named `membership_version` is treated only as a compatibility carrier for the tenant-wide `authorization_epoch`. It is not a membership-row version.

The broker obtains the epoch from canonical `snarg_control` state. The authority function rechecks the current epoch while holding the canonical locks. Any mismatch fails closed. The decision record must store the actual tenant authorization epoch and must not relabel it as a membership version.

A future assertion version should rename this field to `tenant_authorization_epoch`; v1 wire bytes must not be silently reinterpreted.

## 6. Lock-order reconciliation — blocking requirement

PR #253 currently orders authority locks as:
1. principal rows by ascending ID;
2. tenant rows by ascending ID;
3. membership rows by ascending ID;
4. catalogue singleton;
5. catalogue source rows in deterministic key order;
6. tenant authority-state rows by ascending tenant ID.

The identity verifier introduces additional mutable records whose state must serialize correctly with authorization:
- trust-anchor rows, to serialize key revocation against signature verification;
- challenge rows, to serialize single-use consumption;
- binding rows, to serialize binding consumption.

The integrated implementation must extend the global order by placing these identity lock classes **before** the existing authority classes:
1. trust-anchor rows ordered by `(issuer, key_id, audience, record_version)`;
2. challenge rows ordered by challenge ID;
3. verified binding rows ordered by binding ID;
4. principal rows, ascending principal ID;
5. tenant rows, ascending tenant ID;
6. membership rows, ascending membership ID;
7. catalogue singleton;
8. catalogue source rows in deterministic key order;
9. tenant authority-state rows, ascending tenant ID.

This is the proposed combined lock order. Model A is selected for design work, with a narrowly scoped exception to the blanket pre-write rule: challenge issuance, verified challenge consumption, and verified-binding creation may write only isolated identity state before canonical authority locks. Those writes must have no cross-class side effects and remain in the same top-level transaction. All canonical authority mutations must still acquire the complete required authority lock set in this order before the first authority write. No path may acquire an identity lock after taking a principal/tenant/membership/catalogue lock. If a required row is discovered late, abort and retry from the beginning or fail closed; do not append an out-of-order lock.

The verifier must acquire the trust-anchor lock before it verifies and consumes the challenge. The authority function must consume/lock the binding before taking canonical authority locks. Key-management workflows must not acquire authority locks and then attempt to lock trust-anchor rows. A security review must validate this order against every mutation path and the existing trigger behavior before executable SECURITY DEFINER functions are added.

## 7. Required Gate A decisions before DDL

The design review must explicitly approve or revise:
1. Exact trust-anchor tuple, immutable key identity, lifecycle states, overlap rotation, and terminal emergency revocation.
2. Verification-versus-revocation serialization and the extended identity-before-authority lock order.
3. Challenge function input/output shape and single-use semantics.
4. Broker's non-generic signing interface and trusted claim derivation.
5. Scope identifier catalogue and exact resource/action mapping.
6. Tenant-wide authorization-epoch interpretation for v1.
7. Measured transaction, challenge, broker, and pool timeout budgets.
8. Historical decision evidence required for audit and incident response.

No Gate A item is complete merely because this proposal is committed or CI passes.

## 8. Explicit non-goals

This record does not implement the registry, challenge tables, verifier functions, authority functions, OIDC callback/session flow, broker signing service, KMS/HSM integration, audit export, production migrations, runtime grants, deployment, or release. It does not authorize merging PR #258, #259, #260, or this follow-on PR.
