# Canonical Transaction-Bound Identity Integration Plan

**Status:** Day 1 implementation plan and source-reconciliation record. This is not production DDL, an authorization API, or approval to grant runtime privileges.

**Branch baseline:** canonical PostgreSQL authority and lock-order design through PR #253.  
**Related work:** PR #179 (experimental verifier), PR #248 (Keycloak broker contract), PR #250–#253 (canonical runtime, authority and concurrency foundations).

## 1. Day 1 source-review result

PR #179 is useful, exact-head CI-validated experimental evidence, but it is not a production-ready identity implementation and must not be promoted mechanically.

The source review found four integration blockers:

1. **Two assertion encodings are present.** The PoC verifier in `transaction_bound_tenant_identity_poc.sql` parses canonicalized JSONB text. The separately documented Rust v1 encoder and PostgreSQL parser/signature-vector tests use the fixed binary `SNARGTID` format and domain-separated Ed25519 signature input. These formats are incompatible. The canonical integration must use the published binary v1 bytes end-to-end; the JSONB verifier remains disposable test code.
2. **The end-to-end trust path is not tested.** The verifier smoke exercises challenge → signature verification → isolated RLS. The authority bridge test inserts a protected binding as an administrative fixture. Neither proves challenge → binary assertion verification → protected binding → canonical authority decision in one transaction as a least-privilege runtime.
3. **The bridge is not the canonical authority API.** Its prototype assumptions and lock behavior predate the canonical `snarg_control` DDL and PR #252/#253 lock contract. The canonical DDL has no verifier binding, challenge store, or controlled authorization/provisioning functions. Do not port the bridge SQL directly.
4. **Broker trust is not implemented.** PR #248 defines the Keycloak OIDC contract but does not yet provide a complete code-exchange/ID-token-validation/session implementation. PR #179 uses disposable test keys, not external production key custody or an authenticated broker.

The PR #179 branch's latest recorded head, `7b5c0de894304ec080651f787ff927fcbdd220eb`, has 8/8 successful workflows. This is evidence for that exact experimental head only; it does not close the integration blockers above.

## 2. Canonical decisions for the integration

- The only authority source is `snarg_control` as defined by the canonical PostgreSQL migration. Do not use or rename the experimental `aegis_authority` schema.
- Use the binary Tenant Assertion v1 specification and shared positive/negative vectors. Do not use JSONB serialization or reconstruct signed bytes from parsed fields.
- A trusted verifier-owned binding is scoped to both `pg_backend_pid()` and the top-level `pg_current_xact_id()`. No caller-settable GUC, request header, tenant parameter, session variable, or connection-pool metadata establishes identity.
- Challenge issuance, broker signing, verification, authority decision, protected operation, and commit/rollback must occur on the same pinned backend and in one explicit top-level transaction. Autocommit split calls are prohibited.
- The verifier checks the protected trust anchor, exact issuer/audience, signature, time bounds, challenge nonce, backend PID, transaction ID, operation scope, and single-use challenge state before inserting a binding.
- The authority layer resolves exact `(issuer, subject)` against `snarg_control.principals`, compares immutable principal type with assertion actor type, and checks active tenant, principal, membership, current permission and version under the canonical lock protocol.
- The broker must derive identity from validated OIDC/workload authentication and authoritative membership. It must not be a generic signing oracle for caller-supplied claims.
- Keep all runtime table grants absent until the integrated path and adversarial tests pass. pgsodium remains an experimental verifier provider pending managed-provider support and security review.

## 3. Assertion v1 semantic reconciliation

The binary v1 envelope already carries tenant, subject, actor type, issuer, audience, key ID, exact operation scope, issue/expiry times, backend PID, transaction ID, nonce, membership version, and decision ID.

The current canonical authority schema has a tenant-wide `authorization_epoch`, not a separate membership-version column. The prototype bridge compared the assertion's `membership_version` to that tenant epoch, but that comparison was not an approved production contract.

Before implementation, make this semantic explicit in code and tests:

- For v1 compatibility, treat `membership_version` as the observed tenant `authorization_epoch` only if the broker obtains it from the canonical authority transaction and the verifier/authority rechecks it against the current locked epoch.
- Record this as a compatibility semantic, not as a claim that it is an individual membership row version. A future wire version should use an unambiguous `authorization_epoch` field if that distinction is retained.
- The signed `decision_id` must be generated by the trusted broker decision path, unique within its defined scope, and persisted with the authorization evidence. It must never be accepted as an authorization credential by itself.
- Exact `operation_scope` must map to one canonical resource/action pair; prefix, wildcard, or caller-selected scope expansion is forbidden.

If the implementation cannot prove these semantics from the canonical authority state, it must fail closed rather than accept a stale assertion.

## 4. Canonical database boundary to implement

The production migration should add a separately owned verifier namespace (proposed `snarg_identity`) and narrowly scoped functions, subject to bootstrap-role and provider review:

- Protected trust-anchor registry: key ID, issuer, public key, active/validity state and lifecycle metadata. Runtime identities cannot read or mutate it.
- One-time challenge records: cryptographically random nonce, backend PID, top-level transaction ID, creation/expiry, and atomic consumption state.
- Verified bindings: backend PID + transaction ID as the unique scope, plus canonical principal/tenant references, actor type, exact operation scope, authority epoch, key ID and decision ID.
- A fixed-search-path SECURITY DEFINER verifier entry point that accepts only assertion bytes and signature; it does not accept issuer, subject, actor type, tenant, or permission as independent trusted arguments.
- A binding accessor callable only by dedicated canonical authority functions. Runtime roles cannot select the binding table.
- A bounded cleanup/retention mechanism for expired challenge and historical binding rows. Cleanup must not affect a live transaction and must not be callable as a privilege escalation path.

The migration must verify bootstrap prerequisites and exact object owners. It must not create privileged LOGIN roles, silently alter owner memberships, or grant application runtime access.

## 5. Implementation sequence and test gates

### Day 1 — protocol and trust-boundary reconciliation
- Complete the PR #179 source review and record the JSONB/binary mismatch.
- Reconcile the v1 version field with canonical tenant authorization epochs.
- Define protected verifier objects, role ownership, and the verifier-to-authority call boundary.
- Preserve PR #179 as an experimental reference; no mechanical SQL promotion.

### Day 2 — binary verifier foundation
- Implement the canonical binary v1 decoder in the production migration path, independently checked against the Rust implementation and published vectors.
- Verify Ed25519 over the exact domain prefix + original payload bytes.
- Implement protected challenge issuance, expiry and atomic single-use consumption.
- Keep runtime authority grants absent.

### Day 3 — transaction binding and canonical authority decision
- Insert the verifier-owned binding only after complete verification.
- Add an authority decision entry point that consumes the protected binding and enforces actor class, active principal/tenant/membership, exact permission and version checks.
- Acquire locks in the PR #252/#253 global order before any mutation or decision snapshot.
- Persist immutable decision/correlation evidence atomically.

### Day 4 — end-to-end adversarial database tests
- Exercise challenge → sign → verify → binding → authorization → protected operation in one transaction under non-owner runtime roles.
- Cover wrong tenant, wrong actor class, missing permission, stale epoch, revoked membership/principal, wrong audience, expiry, malformed payload, signature tampering, replay, rollback, cancellation and backend reuse.
- Run against PostgreSQL 16 and 17. Exercise the supported transaction-pooling profile.

### Day 5 — broker and OIDC integration
- Implement/complete the real Keycloak Authorization Code + PKCE path and ID-token validation.
- Resolve immutable issuer/subject and current canonical membership before signing.
- Keep signing keys outside PostgreSQL and outside application configuration; define the external signer interface and fail-closed behavior.
- Do not claim production key custody until a real supported KMS/HSM integration and rotation tests exist.

### Day 6 — MVP integration and independent-testing package
- Connect the protected application route to the verified transaction path.
- Verify no legacy caller-settable tenant context remains on the MVP's protected paths.
- Produce clean deployment instructions, test fixtures, threat model, evidence report and explicit known limitations.
- Release only as an independent-testing candidate; no production authorization.

## 6. Non-negotiable adversarial acceptance

The integrated implementation is not accepted unless tests using distinct non-owner, non-superuser, non-`BYPASSRLS` runtime roles prove:

1. A binding cannot be fabricated by runtime roles or read directly by them.
2. A challenge is bound to one backend and one top-level transaction, expires, and is consumed exactly once.
3. Assertion bytes are identical across Rust, broker and PostgreSQL; every required negative vector is rejected.
4. Actor class matches the canonical principal type.
5. Tenant, principal, membership, exact operation and current authorization epoch are checked against canonical authority.
6. Authorization-first and revocation-first races have the ordering specified in PR #252.
7. Principal revocation serializes against concurrent membership provisioning.
8. Audit failure rolls back the corresponding authority mutation/decision.
9. Rollback, cancellation, timeout, reconnect and pool reuse cannot transfer identity to another transaction.
10. No runtime grant is enabled before the full test matrix passes.

## 7. Explicit exclusions

This plan does not assert that the verifier, broker, KMS/HSM integration, complete RLS conversion, external immutable audit export, or provider certification already exists. It does not approve merging PR #179 or copying its experimental `aegis_authority` artifacts. Production readiness remains a separate release gate after independent testing.


## 8. Day 2 implementation boundary (2026-12-23)

A second source pass confirmed the exact Rust v1 wire contract in `crates/snarg-pq-core/src/tenant_assertion_v1.rs` on the experimental identity branch:

- Eight-byte magic `SNARGTID`, followed by one-byte version `1` and one-byte algorithm `1`.
- Six non-empty UTF-8 strings in fixed order, each prefixed by a two-byte big-endian length: tenant (max 128), subject (256), issuer (128), audience (128), key ID (64), operation scope (128). NUL bytes are rejected.
- Actor type is one byte and must be 1, 2, or 3.
- Issued-at and expiry are unsigned 64-bit big-endian values; expiry must be later and no more than 60 seconds after issue.
- Backend PID is unsigned 32-bit big-endian; transaction ID and membership version are unsigned 64-bit big-endian.
- The nonce is exactly 32 bytes and the decision ID exactly 16 bytes. Trailing bytes are rejected. Maximum payload is 939 bytes.
- Detached Ed25519 verification is over the exact byte sequence `SNARG-PQ/TENANT-ASSERTION/v1\0 || payload`; the payload must not be decoded and re-serialized before signature verification.
- The canonical positive vector is 199 bytes and has a matching public key/signature fixture in the Rust module.

### Provider and trust-boundary decision

The experimental SQL verifier calls `pgsodium.crypto_sign_verify_detached` and uses pgsodium for random challenge generation. The integration plan explicitly leaves pgsodium experimental pending provider approval. Therefore no production migration may depend on that extension or claim production signature verification until the provider is selected, installed/version-pinned, privilege-reviewed, and tested on PostgreSQL 16 and 17.

The Rust module uses AWS-LC for Ed25519 verification, but the source review does not establish a trusted database call boundary or a complete verifier-to-authority transaction. A future implementation must choose and test one explicit model:
1. an in-transaction trusted verifier component with a database role boundary that ordinary application roles cannot impersonate; or
2. an approved database-side crypto provider with fixed ownership and narrowly scoped verifier entry points.

A caller-provided boolean, arbitrary SQL parameter, custom GUC, or ordinary application-role call is not proof that signature verification occurred. The binding write must be reachable only through the selected trusted verifier boundary.

### Day 2 gate status

- Wire-format source contract: reconciled against Rust implementation.
- Exact positive vector and domain separation: identified.
- Production database crypto provider: **open / blocking**.
- Protected challenge issue/consume and transaction binding in canonical schema: **not implemented**.
- End-to-end least-privilege PostgreSQL 16/17 tests: **not implemented**.
- Runtime authority grants: remain absent.

Do not mark Day 2 complete until the provider/trust boundary is selected and the challenge, verification, and binding path is implemented and adversarially tested. This source-reconciliation update is documentation only and is not CI or implementation evidence.


## 9. PostgreSQL verifier-provider spike evidence (2026-12-24)

The isolated pgrx provider work in PR #257 reached an exact-head CI result on commit `7061bd7a1042cda6380b23d3d814ba80266adc89`:

- All 8 repository workflows completed successfully.
- The dedicated provider workflow passed on PostgreSQL 16 and PostgreSQL 17.
- Both database targets passed the binary verifier integration tests, generated-SQL inspection, a real extension upgrade from 0.1.0 to 0.1.1, fresh 0.1.1 installation, extension/function ownership assertions, and least-privilege runtime restrictions.
- CycloneDX 1.6 SBOM generation and artifact retention passed; the verified dependency lockfile publication job also passed.

This closes the isolated extension packaging/upgrade/ownership test gate for that exact PR #257 head. It does **not** certify the provider for production or implement the canonical identity trust path.

### What remains open

- The extension's current verifier accepts payload, public key, and signature as arguments. The canonical integration must obtain the public key only from a protected trust-anchor registry; the application caller must not choose the trust anchor.
- A protected verifier entry point must parse the signed key ID and identity fields from the original binary payload, check challenge/backend/top-level-transaction binding, atomically consume the challenge, and create the protected binding only after signature verification.
- The verifier function must be inaccessible to ordinary runtime roles except through the narrowly scoped trusted entry point. Extension installation and object ownership remain controlled by the deployment/bootstrap boundary.
- The current passing tests do not cover challenge issuance, trust-anchor lookup, binding creation, canonical authority decisions, or the end-to-end flow under a non-owner runtime identity.
- pgrx/AWS-LC is now a tested implementation candidate on PostgreSQL 16/17, not an approved production provider. Independent review, reproducible-build evidence review, upgrade/CVE policy, and a complete trust-boundary test remain required.

### Updated gate status

- Binary v1 verification primitive and exact vector: **implemented experimentally; PG16/17 tested**.
- Extension 0.1.0 → 0.1.1 upgrade and fresh installation: **passed on PG16/17**.
- Extension ownership and ordinary-runtime privilege restrictions: **passed on PG16/17**.
- CycloneDX SBOM and dependency-lock retention: **passed for the exact PR #257 head**.
- Protected trust-anchor lookup and challenge issuance/consumption: **not implemented**.
- Verifier-owned backend/transaction binding: **not implemented**.
- Canonical authority decision and adversarial end-to-end tests: **not implemented**.
- Production provider approval and independent security review: **open**.
- Runtime authority grants: **remain absent**.

The next implementation step is the protected verifier boundary and its trust-anchor/challenge data model. Do not grant application roles direct access to the verifier, trust-anchor, challenge, or binding tables while that work is incomplete.


## 10. Protected verifier boundary design decision (2026-12-24)

The PR #257 provider is a **cryptographic primitive**, not the application-facing verifier API. Its SQL signature accepts a public key as an argument, so it must never be exposed directly as an authorization interface.

The next implementation is split into two privilege layers:

1. **Provider primitive (extension-owned):** the pgrx function verifies the exact binary payload and detached Ed25519 signature. It has no authority to create identity bindings, consume challenges, or decide permissions.
2. **Trusted database verifier (canonical owner):** a fixed-search-path `SECURITY DEFINER` function in a separately protected `snarg_identity` schema obtains the public key from the protected trust-anchor registry, calls the provider primitive, validates transaction/challenge context, consumes the challenge, and writes the verifier-owned binding atomically.

### Required privilege arrangement

- Revoke provider primitive EXECUTE from PUBLIC immediately after extension installation.
- Grant EXECUTE on the primitive only to the dedicated non-login identity-function owner (or the exact canonical owner role selected by the migration); do not grant it to application runtime roles.
- Own `snarg_identity` tables and SECURITY DEFINER functions with a dedicated NOLOGIN role. The deployment migrator may assume that owner only through the existing narrowly scoped SET-only membership arrangement.
- Revoke all schema/table/function privileges from PUBLIC. Runtime roles receive EXECUTE only on the minimal challenge/request and protected-operation entry points after the full end-to-end gate passes.
- The trusted verifier must not accept a caller-selected public key, issuer, subject, tenant, actor type, audience, permission, or authorization epoch as independent trusted inputs. It accepts the signed assertion bytes and signature plus only the minimum challenge handle needed to locate server-created state.
- The verifier parses the key ID and signed claims from the original payload for lookup and policy checks, but verifies the signature over the original payload bytes without re-serialization.
- The trust-anchor row supplies the public key and exact allowed issuer/audience/key lifecycle. The assertion's key ID is a lookup selector, never proof of trust by itself.
- The challenge row binds nonce, backend PID, top-level transaction ID, exact expected operation scope, issue/expiry window, and single-use state. The verifier checks these against both the assertion and live PostgreSQL transaction context.
- Challenge consumption, binding insertion, and later canonical authority decision must share the same pinned backend and explicit top-level transaction. Any error rolls back the complete unit.
- The binding table is not directly selectable or writable by application roles. Only the canonical authority decision function may consume it.

### Implementation gates before any runtime grant

A disposable PostgreSQL 16/17 integration harness must prove:

1. The ordinary runtime cannot execute the raw provider primitive or provide its own public key through any callable authorization route.
2. The ordinary runtime cannot read or mutate trust anchors, challenges, or verified bindings.
3. A valid assertion succeeds only with a matching active trust anchor and matching one-time challenge.
4. Wrong key ID, issuer, audience, tenant, subject, actor type, scope, backend PID, transaction ID, nonce, expiry, signature, or stale authority epoch fails closed.
5. Replay fails; rollback restores challenge usability only when the whole transaction rolled back; a committed challenge cannot be consumed twice.
6. A binding cannot be reused on a different backend or top-level transaction, including after pool reuse.
7. The trusted verifier cannot be called with arbitrary caller-supplied identity claims or a caller-supplied public key.
8. All lock acquisition follows the PR #252/#253 order and authorization/revocation race tests pass.
9. Audit/decision evidence is atomic with the protected operation.
10. The complete path passes under distinct non-owner, non-superuser, non-`BYPASSRLS` runtime roles on PostgreSQL 16 and 17.

### Explicit non-decision

This design does not yet select production signing-key custody, authorize a KMS/HSM integration, approve the extension for production, or grant runtime privileges. It is the boundary design for the next isolated implementation PR. The provider primitive's 8/8 CI result is not evidence that this trusted wrapper or end-to-end authorization path exists.


## 11. Extension bootstrap and owner-boundary reconciliation (2026-12-24)

A source review of the canonical authority migration (PR #251) and the pgrx extension control/installation harness (PR #257) establishes an additional deployment constraint:

- The provider control file declares `superuser = true`. A normal `snarg_control_migrator` LOGIN is explicitly non-superuser and must remain so. Therefore the provider cannot be installed by simply adding `CREATE EXTENSION` to the ordinary SQLx authority migration.
- The provider installation harness creates the extension as a bootstrap superuser. The extension and its SQL functions are initially owned by that installer. The test harness demonstrates that a separate runtime role can be granted primitive EXECUTE, but that test grant is not the production privilege arrangement.
- The extension currently defaults to the `public` schema. The canonical verifier must schema-qualify the primitive and the deployment must revoke PUBLIC EXECUTE before any application connection can use it. Do not rely on the default function ACL.
- PR #251 creates `snarg_control_owner`, `snarg_control_migrator`, and `snarg_migration_ledger_owner`; it does not provision a dedicated `snarg_identity_owner`. The identity owner and its exact SET-only migrator membership must be explicitly designed and tested rather than assumed to exist.

### Required two-stage deployment boundary

1. **Privileged bootstrap stage (separate from application/migration runtime):** install the pinned provider extension on PostgreSQL 16 and 17, verify the expected extension version and object ownership, immediately revoke PUBLIC EXECUTE on every provider function, and grant the raw verifier primitive only to the dedicated NOLOGIN identity-function owner. Bootstrap credentials must not be present in the application runtime.
2. **Non-superuser migration stage:** using the existing deployment migrator's narrowly scoped SET-only membership, create/own the `snarg_identity` schema, trust-anchor/challenge/binding tables, and fixed-search-path SECURITY DEFINER functions as `snarg_identity_owner`. The migrator itself must not own these objects or retain direct table privileges after migration.
3. **Runtime stage (still gated):** grant no direct provider, trust-anchor, challenge, binding, or authority-table access. Runtime entry points remain withheld until the integrated PostgreSQL 16/17 adversarial test matrix passes.

### Acceptance additions

- Prove that the non-superuser migrator cannot install, update, relocate, or drop the superuser-only extension.
- Prove that bootstrap installation leaves the extension and provider functions with the intended controlled owner and schema on both supported PostgreSQL versions.
- Prove PUBLIC and all ordinary runtime roles lack EXECUTE on the raw primitive; only `snarg_identity_owner` can call it.
- Prove the SECURITY DEFINER verifier can call the primitive without granting the application runtime any primitive privilege.
- Prove the migration cannot accidentally create identity objects as the migrator LOGIN or canonical control owner.
- Exercise clean installation and provider upgrade with the bootstrap stage followed by the non-superuser migration stage; test failure and rerun behavior at each boundary.

This is a deployment/privilege constraint, not implementation completion. No extension bootstrap credentials, runtime grants, or production provider approval are introduced by this design note.
