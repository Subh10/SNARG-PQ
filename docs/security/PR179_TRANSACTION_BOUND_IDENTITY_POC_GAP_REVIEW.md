# PR #179 — Transaction-Bound Identity PoC Gap Review

**Reviewed ref:** `security/transaction-bound-tenant-identity-poc`  
**Reviewed commit:** `071f23e19a314f081aae6d3ab0e0db0cd46770f7`  
**Review type:** repository-level design and code-path review; not an independent penetration test or live production database attestation.  
**Disposition:** CI-validated experimental PoC only. Do not promote its SQL into production migrations or treat this review as production approval.

## Executive finding

The PoC demonstrates a useful database primitive: a signed assertion can be verified against a one-time challenge and bound to a PostgreSQL backend and transaction, with an isolated PgBouncer transaction-pooling smoke test. The separate authority bridge demonstrates an authorization predicate that derives issuer, subject, and tenant from a protected binding.

Those demonstrations are not yet one end-to-end production trust path. The current CI suite exercises the verifier harness and the authority bridge contract separately; the bridge contract inserts a binding directly as a fixture rather than obtaining it by calling the verifier. The production broker, real upstream authentication, external key custody, integrated operation authorization, and legacy RLS conversion remain absent.

## Findings

### F1 — Two incompatible authority schema directions exist
**Severity: High — architecture blocker**

- The first-deployment profile describes a canonical `snarg_control` authority.
- The test-only authority schema prototype also creates `snarg_control`, with text tenant keys, global role/permission catalogues, and resource/action permissions.
- Migration `0015_tenant_membership_authority.sql` instead creates `aegis_authority`, UUID tenant IDs, tenant-scoped roles, and a distinct operation-scope permission model.

These are not interchangeable names for the same migration. The production authority schema, lifecycle model, identifiers, permission catalogue, ownership, and migration path must be reconciled before a broker or integration migration is implemented. Do not silently pick one by editing application code around it.

### F2 — The authority bridge drops the authenticated actor class
**Severity: High — authorization contract gap**

`snarg_identity.bindings` records `actor_type`, and `snarg_control.principals` records `principal_type`. However, `authorize_current_operation(resource, action)` forwards only issuer, subject, and tenant to `authorize_operation`; the predicate does not compare the binding's actor type with the stored principal type.

The integrated authorization path must carry and enforce the immutable actor class (human/service/worker), including the allowed credential class and permission policy for that class. Add negative tests for mismatched actor class and principal type.

### F3 — The CI authority-bridge test does not exercise the verifier-to-authority chain
**Severity: High — evidence gap**

`tenant_authority_transaction_bridge_contract.sql` inserts a row into the protected binding table as an administrative fixture, then tests the bridge. It does not obtain that binding by calling `snarg_identity.verify_assertion`. Separately, the Python PgBouncer harness tests the verifier and tenant-record RLS path, but does not call the authority bridge.

Add a single end-to-end test that obtains a challenge, verifies a signed assertion as the least-privilege runtime role, then invokes the authority decision through the resulting protected binding in that same transaction. Include wrong tenant, wrong actor class, missing permission, revoked membership, replay, rollback, and backend reuse cases.

### F4 — The verifier PoC encoding is not the approved assertion v1 wire format
**Severity: High — protocol blocker**

The transaction-bound SQL PoC signs canonicalized JSONB text directly. The Rust `tenant_assertion_v1` module and published vector define a fixed binary payload and domain-separated Ed25519 input. The JSONB PoC also lacks the v1 fields for operation scope, membership version, and decision ID.

Keep the JSONB implementation explicitly disposable. Before production integration, select one deterministic format and make the broker, Rust implementation, PostgreSQL verifier, and shared positive/negative vectors agree byte-for-byte. The first-deployment profile currently calls for binary v1; that decision and the PoC need explicit reconciliation rather than parallel formats.

### F5 — The bridge is not integrated into existing RLS and SECURITY DEFINER paths
**Severity: Critical — tenant-isolation blocker**

The PoC's RLS policy covers only its isolated `snarg_identity.tenant_records` fixture. The repository gap audit identifies ten existing migrations that read caller-settable `aegis.tenant_id` and six repository modules that set tenant context through `set_config`. Existing SECURITY DEFINER paths are not converted to derive identity from the verified binding.

Do not claim repository-wide tenant isolation from the PoC. Convert the affected policies, routines, and repository paths only as one coherent, reviewed migration after the production verifier and authority contract are settled. Add catalog-level privilege assertions and real non-owner runtime tests.

### F6 — No production identity broker or upstream authentication is implemented
**Severity: Critical — authentication blocker**

The SQL harness accepts assertions signed by a test key inserted by the privileged test harness. It does not implement OIDC token validation, trusted issuer/JWKS configuration, workload identity authentication, immutable identity mapping, tenant provisioning, or a broker authorization decision. A valid signature proves possession of the test signing key; it does not prove that a real user or workload authenticated or belongs to the asserted tenant.

Implement the broker only after the authority schema and human/workload identity profiles, provisioning lifecycle, and authorization policy are agreed. Client-supplied tenant, subject, issuer, actor class, or claims must never become trusted merely because they are included in a signed request.

### F7 — Production signing-key custody and lifecycle are absent
**Severity: Critical — key-management blocker**

The PoC uses a CI-generated Ed25519 key and an administrative public-key insert. The trust table has only a simple active flag. There is no production KMS/HSM signer integration, broker-specific signing permission, key versioning, overlap rotation, emergency revocation procedure, or independently auditable key lifecycle.

Keep private keys outside PostgreSQL, application configuration, CI, and source control. Implement and test external signing, public-key publication, rotation, revocation, and emergency disablement before production use.

### F8 — Membership version and authorization-decision binding are not carried end-to-end
**Severity: High — revocation and audit gap**

Migration 0015 introduces tenant and membership versioning, but the transaction-bound JSONB assertion and protected binding table do not carry a membership/authorization epoch or decision ID. The bridge performs a live permission query, which is useful, but the PoC does not demonstrate a single coherent epoch/decision contract across broker issuance, verifier binding, and protected operations.

Choose one explicit revocation model: live authorization on every protected operation, or a versioned assertion checked against current authority state in the same transaction. If epochs are retained, bind the relevant tenant, principal, membership, and policy/catalogue versions and test concurrent revocation. Persist an auditable decision/correlation identifier without trusting caller input.

### F9 — Challenge and binding lifecycle controls are incomplete
**Severity: Medium/High — operational hardening gap**

The PoC records challenge creation time but does not enforce a challenge-age limit or implement cleanup/retention for challenge and binding rows. Runtime roles can request challenges, but the harness does not implement production rate limits, transaction/statement timeouts, or resource-abuse controls.

Specify challenge expiry and cleanup, bounded storage, rate limits, idle transaction limits, and safe handling of abandoned transactions. Verify that commit, rollback, cancellation, reconnect, and pool reuse cannot carry an identity into another transaction.

### F10 — Provider and deployment support are not established
**Severity: High — deployment blocker**

The successful workflow builds a pinned PostgreSQL 16/pgsodium environment and one PgBouncer transaction-pooling setup. This is useful reproducible CI evidence, not a provider support decision. It does not establish support across managed PostgreSQL offerings, extension lifecycle/permissions, supported PostgreSQL versions, alternative pooler modes, or operational patching.

Select and document the supported PostgreSQL/verifier/provider matrix. Treat pgsodium as an experimental candidate until managed-provider compatibility, maintenance, ownership, extension privileges, and independent review are evidenced.

## Required next implementation order

1. Reconcile `snarg_control` and `aegis_authority` into one approved authority schema and migration plan.
2. Complete the actor-class and authorization-decision contract, including revocation/version semantics.
3. Align the verifier with the approved deterministic assertion v1 format and shared vectors.
4. Add one end-to-end verifier → protected binding → authority decision test under least-privilege roles.
5. Implement authenticated OIDC and workload-identity adapters, tenant provisioning, and the broker.
6. Integrate external signing-key custody, rotation, revocation, audit, rate limits, and failure handling.
7. Convert all identified GUC-based RLS and SECURITY DEFINER paths coherently; add live catalog/ACL attestation.
8. Expand pooler, concurrency, rollback, cancellation, reconnect, provider-matrix, and independent review coverage.

## Current gate status

- **Passed:** exact-head CI for the current PR head, including the isolated PostgreSQL schema/bridge contracts, pgsodium verifier smoke, PgBouncer two-principal smoke, Rust tests, TLS interoperability, and bounded fuzz smoke.
- **Not passed / not implemented:** production broker, real upstream authentication, one canonical production authority schema, end-to-end verifier-to-authority test, production key custody, repository-wide RLS conversion, provider support matrix, and independent security review.

**Conclusion:** PR #179 is a materially stronger and CI-validated proof of concept, but it is not production-ready. Keep it draft and unmerged until the critical trust-path gaps are closed and independently reviewed.
