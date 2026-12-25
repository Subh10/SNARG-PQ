# PostgreSQL Tenant Authority — Decision Closure Proposal

**Status:** Proposed implementation defaults; security/product sign-off required before production deployment  
**Parent:** `POSTGRES_TENANT_AUTHORITY_SCHEMA_PROPOSAL.md`  
**Purpose:** Resolve the eight open schema decisions with conservative, testable defaults so executable DDL can proceed without silently inventing security policy.

These defaults are implementation proposals, not evidence of approval, production controls, or completed implementation. Any change must be recorded as a versioned decision before the corresponding migration is finalized. The project owner's 2026-12-26 Tenant Assertion v1 decision keeps PR #255's fixed-order binary candidate as the sole provisional v1 direction and reserves CBOR/COSE only for possible separately versioned future consideration; this does not approve v2 or authorize implementation.

## Decision matrix

| # | Topic | Proposed default | Required verification |
|---|---|---|---|
| 1 | Principal identity normalization | Store validated issuer and subject as separate, case-sensitive identifiers. Normalize issuer only through a strict URI canonicalization profile owned by each authentication adapter; never lowercase or otherwise rewrite subject. Support multiple explicit identity bindings per principal through a separate `principal_identity_bindings` relation, each uniquely bound to one issuer/subject pair and linked only through an audited control-plane operation. | Golden normalization vectors; issuer alias/collision tests; subject case tests; attempted implicit account-link tests. |
| 2 | Tenant roles | Do not add a role-assignment table in the first schema. Use versioned permission identifiers in `authorization_grants`; any product role bundle expands to explicit grants in the control plane. | Unknown permission and policy-version tests; role-bundle expansion tests; deny-by-default tests. |
| 3 | Invitations | Add a separate invitation relation. Invitation records do not create a principal or membership. Store only a cryptographic hash of a high-entropy, single-use invitation secret; bind it to tenant, intended identity (if specified), permitted grant bundle, expiry, creator, and idempotency key. Proposed default expiry: 7 days; acceptance requires successful authentication matching the intended identity and an authorized acceptance transaction. | Expiry, replay, wrong-identity, revoked-invitation, token-hash, duplicate-request, and atomic-acceptance tests. |
| 4 | Platform-admin bootstrap and recovery | Bootstrap only through a documented deployment ceremony using a separately provisioned control-plane identity; no first-user auto-admin and no application endpoint that self-elevates. Require phishing-resistant MFA for interactive platform administration. Sensitive tenant suspension, platform-admin changes, and recovery should require dual control where operationally feasible. Break-glass remains disabled until separately designed. | Bootstrap/recovery threat model, MFA enforcement evidence, approval/audit tests, credential rotation and emergency runbook review. |
| 5 | Audit retention and privacy | Keep append-only, redacted authority events in PostgreSQL and export them to a separately administered tamper-evident archive. Proposed baseline: 365 days searchable in the primary database; archive retention must be configured per deployment jurisdiction and contract before production (do not hard-code a universal multi-year period). Never store credentials, tokens, secrets, or unnecessary identity claims. | Atomic mutation/audit tests, archive delivery/replay tests, retention deletion controls, access audit, privacy review. |
| 6 | Authorization/revocation concurrency | Use a single PostgreSQL transaction for broker authorization and assertion issuance. Lock tenant, principal, membership, and relevant grant rows in a documented deterministic order using row locks; revocation updates the same rows and therefore serializes against issuance. Do not cache positive authorization decisions in the first release. Proposed maximum assertion lifetime: 60 seconds, additionally bound to one-time transaction challenge and verifier policy. | Concurrent revoke-vs-issue tests proving the linearization point; deadlock/retry tests; expiry, replay, pool reuse, and transaction rollback tests. |
| 7 | Database privilege boundary | Use dedicated NOLOGIN owners and narrowly scoped provisioning/broker login roles. Mutations occur only through reviewed, fixed-purpose SECURITY DEFINER procedures with pinned safe search_path, schema-qualified references, revoked PUBLIC execute, explicit EXECUTE grants, and no dynamic SQL from caller input. RLS is defense-in-depth, not the authority boundary. Runtime and broker roles receive no direct authority-table DML; runtime receives no BYPASSRLS, ownership, or privileged role membership. | Live ACL/ownership/default-privilege attestation; SECURITY DEFINER audit; role-escalation tests; RLS bypass and direct-DML negative tests. |
| 8 | Assertion encoding and verifier profile | **Tenant Assertion v1 direction:** PR #255 fixed-order binary candidate is the sole provisional v1 direction, subject to its separate nine-condition owner decision and independent security review. **Future-version reservation only:** deterministic CBOR (RFC 8949) plus a precisely profiled COSE_Sign1 construction may be considered for a separately versioned future protocol; it is not a v1 alternative, not approved, and not authorized for implementation. Keep signing keys behind a KMS/HSM-backed signer interface. Treat pgsodium as a PoC provider only; production verifier/provider approval is per supported managed-PostgreSQL profile and remains a release blocker until tested. | For v1: satisfy all nine Tenant Assertion v1 conditions, independent cross-language vectors, key lifecycle tests, and provider compatibility gates. Any future CBOR/COSE version requires its own complete profile, independent implementations, conformance corpus, downgrade tests, KMS/HSM custody review, and explicit approval. |

## DDL scope authorized by this proposal

Once the decision matrix is reviewed, the first executable migration may implement only the authority data model and privilege skeleton:

1. `tenants`
2. `principals`
3. `principal_identity_bindings`
4. `tenant_memberships`
5. `authorization_grants`
6. `tenant_invitations`
7. `tenant_authority_audit_events`
8. Dedicated NOLOGIN owner roles and narrowly scoped login-role grants, subject to deployment-role naming conventions.

The migration must be additive and reversible where safe. It must not yet rewrite the ten legacy GUC-based migrations or six repository paths, enable production tenant isolation, or make the experimental pgsodium verifier the production default. Those changes require the broker, provider, and live-database trust-boundary tests to be ready as one coherent security change.

## Hard gates before implementation is called production-ready

- Product/security owner sign-off on invitation policy, platform-admin MFA/dual-control policy, audit retention, and assertion lifetime.
- Independent review of identity normalization, identity linking, authorization concurrency, and procedure ownership.
- Exact supported PostgreSQL/managed-provider matrix.
- Migration tests from empty database and supported upgrade baselines.
- Live role/ACL/RLS/SECURITY DEFINER attestation.
- Adversarial tests for cross-tenant access, principal linking, invitation abuse, concurrent revocation, replay, rollback, cancellation, reconnect, and pooled-connection reuse.
- Exact-head CI green and review of all resulting code.

## Explicit non-claims

This document does not implement any schema, invitation flow, MFA, dual control, audit archive, broker, signer, verifier, or tenant isolation. It proposes defaults to unblock review and DDL design. PRs #178 and #179 remain experimental/draft; PRs #204 and #205 remain unmerged architecture documentation.
