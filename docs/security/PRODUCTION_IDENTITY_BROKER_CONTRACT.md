# Production Identity Broker — Security Contract

**Status:** implementation contract / design gate; no production broker is implemented.
**Tracking:** issue #177; experimental verifier: PR #179; integration candidate: PR #175.

This document defines the minimum contract between an authenticated identity broker and the PostgreSQL transaction-bound verifier. It does not authorize promotion of the PostgreSQL proof of concept into production migrations.

## 1. Trust boundaries

The broker is the only component authorized to convert an authenticated principal plus an authorized tenant membership into a signed database identity assertion.

- The API/application authenticates the human, service, or worker using an approved identity provider or workload identity mechanism.
- The broker independently validates authentication: signature, issuer, audience, allowed algorithm, key ID, expiry, not-before, nonce/state where applicable, and immutable subject.
- The broker resolves tenant membership and actor permissions from an authoritative membership/identity store. A tenant ID supplied by the client is a requested tenant, never proof of membership.
- The broker signs only after successful authentication, membership, actor-type, and requested-operation checks.
- PostgreSQL verifies the broker signature against a protected, active public trust anchor and binds identity to the current backend and top-level transaction.
- Application code must not access the broker signing key or a signing oracle that accepts arbitrary claims.

The broker must fail closed if an identity provider, membership store, policy engine, key service, or required audit dependency is unavailable.

## 2. Required broker protocol

### Begin database identity

The application opens an explicit database transaction and obtains a one-time challenge on the same checked-out connection. The challenge includes a CSPRNG nonce of at least 256 bits, backend PID, top-level transaction ID, verifier audience/protocol version, and bounded lifetime. The transaction remains open and the connection pinned while contacting the broker. Autocommit split calls are prohibited.

### Request an assertion

The broker request carries the opaque database challenge, requested tenant, requested operation/scope, and protocol version. It must not treat caller-supplied subject ID, actor type, issuer, or arbitrary claims as authoritative.

The broker derives issuer from configuration; subject from the validated immutable identity; actor type from the authenticated credential class (human, service, worker); tenant only after authoritative membership and policy checks; audience from fixed configuration; and issued/expiry times from its clock. Challenge nonce, backend PID, and transaction ID are copied from the challenge and checked again by PostgreSQL against the live transaction.

A tenant that is unknown, inactive, outside the principal's membership, or unauthorized for the requested operation must be denied. No fallback tenant is permitted.

### Return an assertion

The response contains only the signed assertion, signature, key identifier, and non-sensitive decision metadata. The signature covers the complete versioned assertion byte sequence. The database rejects unknown fields, duplicate fields, malformed encodings, oversized claims, unknown/revoked keys, wrong issuer/audience, unsupported actor types, invalid time bounds, challenge mismatch, and replay.

**Encoding gate:** PR #179's JSONB-text representation is a disposable PoC encoding, not a production wire-format decision. Before broker implementation, select a deterministic cross-language encoding profile (for example, rigorously specified canonical JSON or deterministic CBOR) and publish positive/negative test vectors. Do not assume PostgreSQL JSONB text is a stable cross-language canonicalization standard.

## 3. Authentication and authorization

### Human principals
- Validate OIDC ID tokens or equivalent against pinned issuer and audience configuration.
- Validate issuer, audience, signature algorithm/key, key ID, expiry, not-before where present, and required nonce/authentication-time policy.
- Use the stable issuer + subject pair as the principal key; email and display name are not identity keys.
- Resolve active tenant membership and operation-level permissions server-side.

### Service and worker principals
- Authenticate using workload identity (for example, SPIFFE/SPIRE) or a mutually authenticated, rotated service credential.
- Bind immutable workload identity to explicit tenant and narrowly scoped service/worker permissions.
- Never infer tenant authority from environment variables, request headers, custom PostgreSQL GUCs, or caller-supplied tenant claims.

Authentication proves who the caller is; it does not prove tenant membership or permission. Membership decisions must be auditable and time-bounded. Revoked membership, disabled tenants, suspended principals, and expired workload credentials deny new assertions. Break-glass cross-tenant support must be a separate strongly authenticated and audited workflow, never an implicit bypass.

## 4. Signing-key custody and rotation

- Keep Ed25519 private signing keys in a KMS/HSM or equivalent controlled signing service, never in PostgreSQL, application configuration, CI variables, logs, or source control.
- Give the broker runtime identity only the minimum signing permission for its configured assertion key.
- Separate development, test, staging, and production trust anchors and audiences.
- Publish/activate public keys through privileged control-plane operations; runtime SQL roles cannot read or mutate the trust registry.
- Support overlapping rotation: publish new public key, verify propagation, switch signing, observe acceptance, then retire old key.
- Document emergency revocation, maximum propagation time, and an auditable kill switch.
- Audit key ID, issuer, decision ID, key version, and outcome. Never log private keys, upstream bearer tokens, or sensitive claims.

## 5. Transaction and pooler protocol

The challenge and assertion verification occur inside one explicit transaction on one backend. The application checks out a connection, begins a transaction, obtains a challenge, sends it to the broker over an authenticated channel, receives the assertion, verifies it on the same connection, performs tenant-scoped work, and commits only on success; otherwise it rolls back.

For PgBouncer transaction pooling, the backend remains pinned for the complete explicit transaction. A fresh transaction starts with no inherited identity. Each supported pooler mode/configuration requires automated tests for cancellation, rollback, reset, reconnect, and concurrency. If pinning cannot be maintained, fail closed rather than falling back to session GUC identity.

## 6. Database verifier requirements

- Verify signatures using an approved, provider-supported cryptographic implementation.
- Derive tenant and actor identity only from a verified transaction binding.
- Never trust aegis.tenant_id, aegis.actor_subject_id, or other caller-settable GUC values as identity.
- Protect trust-anchor, challenge, and binding tables with dedicated NOLOGIN owners.
- Use SECURITY DEFINER functions only where required, with fixed safe search paths, explicit grants, least-privilege owners, and no runtime schema-write privileges.
- Ensure every RLS policy and SECURITY DEFINER entry point uses the same verified-principal derivation.
- Reject malformed/oversized input and fail closed on verifier/provider errors.
- Scope identity to the top-level transaction; rollback, commit, and pool reuse must not transfer it.

The pgsodium verifier in PR #179 remains an experimental provider candidate. Production selection requires provider-by-provider availability, lifecycle, patching, extension ownership/grants, supply-chain, and managed-database support evidence.

## 7. Required broker acceptance tests

- Invalid, expired, wrong-issuer, wrong-audience, wrong-algorithm, wrong-key, revoked-key, malformed, and replayed upstream credentials are rejected.
- A valid principal without tenant-B membership cannot obtain a tenant-B assertion, even when it requests tenant B directly.
- Suspended/expired membership and unauthorized operation scope are denied.
- Caller-supplied subject, actor type, issuer, audience, and arbitrary claims are never authoritative.
- Human, service, and worker identities map to the correct actor type and immutable subject.
- Membership changes and emergency revocation have documented, tested propagation.
- No application/runtime principal can access signing keys or invoke a generic arbitrary-claims signing API.
- Broker and PostgreSQL verifier test vectors match byte-for-byte.
- Broker, membership-store, KMS, clock, or malformed-challenge failures deny access.
- Security audit events are emitted without leaking credentials or private claims.

## 8. Production integration gates

Do not convert the existing 14 PostgreSQL migrations or replace the six identified PgPool repository paths until:

1. A production broker implements authenticated human/service/worker flows.
2. Authoritative tenant-membership and operation-level authorization are enforced.
3. A deterministic assertion encoding and shared cross-language vectors are approved.
4. Production signing-key custody, rotation, revocation, audit, and emergency procedures exist.
5. A verifier provider is selected for every supported PostgreSQL deployment profile.
6. Every RLS/SECURITY DEFINER path derives identity from the verified transaction binding.
7. All existing migrations and repository query paths are converted and reviewed as one coherent security change.
8. Adversarial tests cover shared-pool concurrency, rollback, cancellation, reconnect, replay, privilege escalation, and cross-tenant reads/writes.
9. An independent PostgreSQL security review examines the complete diff and evidence.

**Current status:** this is a design artifact. PR #179 remains a proof of concept; PR #175 remains an integration candidate. Neither is production-ready or approved for merge.