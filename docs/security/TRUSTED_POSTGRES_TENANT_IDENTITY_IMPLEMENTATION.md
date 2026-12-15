# Trusted PostgreSQL Tenant Identity — Implementation Plan

Status: approved architecture direction; implementation and security review pending.
Tracking issue: #177
Parent integration: PR #175 (must remain draft and unmerged until this work is complete).

## Approved deployment requirement

Shared multi-tenant SaaS connection pooling remains a mandatory supported deployment mode. Dedicated single-tenant and sovereign deployments remain supported profiles, not substitutes for the shared SaaS security boundary.

## Required trust model

A trusted identity broker authenticates the human, service, or worker and issues a short-lived, cryptographically authenticated assertion bound to:

- tenant ID and immutable subject ID;
- actor/workload type and authenticated issuer;
- intended database/service audience;
- issued-at, not-before, and expiry;
- unique transaction nonce / assertion identifier;
- the specific database backend session (or an equally strong, independently verified connection binding).

The database must verify the assertion inside a narrowly privileged trust boundary before deriving tenant and actor identity. A caller-settable GUC may carry opaque assertion bytes as untrusted input only; it must never itself be treated as identity. Every RLS policy and every SECURITY DEFINER entry point must derive identity by invoking the trusted verifier. Caller-supplied tenant/actor parameters are consistency checks only and must match verified claims.

## Non-negotiable properties

1. The signing/verification secret or trust anchor is unavailable to ordinary runtime SQL roles. Runtime roles cannot read, change, rotate, or invoke a key-export path.
2. Verification enforces signature, issuer, audience, time bounds, tenant/subject binding, and transaction/session binding.
3. Replay across transactions, backend sessions, tenants, and pooled-connection borrowers is rejected. A nonce is consumed/bound atomically to one backend transaction; repeated policy/function checks in that same transaction remain valid.
4. Pool checkout and check-in are fail-closed: identity is established for one transaction, cannot bleed into the next borrower, and rollback/connection errors clear or invalidate the binding.
5. Revocation and key rotation have explicit bounded propagation, audit, and emergency-disable semantics.
6. SECURITY DEFINER functions use fixed safe search paths, dedicated NOLOGIN/NOSUPERUSER/NOBYPASSRLS owners, least privilege, and explicit grants. No runtime owner, superuser, BYPASSRLS, role-membership, schema-write, or direct-table-grant bypass is permitted.
7. No tenant or actor authorization decision depends on aegis.tenant_id, aegis.actor_subject_id, or another caller-controlled custom setting.

## Architecture spike required before schema conversion

Do not mass-edit migrations until a small end-to-end prototype demonstrates the trust boundary on the supported PostgreSQL version.

Evaluate at least:
- a signed assertion with a database-verifiable HMAC using a protected key and narrowly scoped verifier; and
- an asymmetric verification approach. `pgsodium` is the first concrete candidate to test because it exposes libsodium's detached public-key signature verification API; the broker private key can remain outside PostgreSQL. It is not yet an approved dependency and its availability/deprecation posture must be checked against every target managed PostgreSQL provider.

Important PostgreSQL 16 finding: stock `pgcrypto` provides `hmac()` but does not provide asymmetric signature verification; its PGP implementation explicitly does not support signing. Therefore, do not assume `pgcrypto` can verify a broker's public-key signature. See `docs/security/POSTGRES_IDENTITY_VERIFIER_SPIKE_FINDINGS.md` for the capability assessment and candidate designs.

The HMAC candidate changes key custody: the broker and database verifier must share the secret. A protected database key table and narrow verifier may isolate it from ordinary runtime SQL roles, but not from database administrators/superusers. The verifier must not become a generic MAC oracle. The spike must document the exact cryptographic primitive, canonical byte encoding, key custody, rotation, issuer/audience policy, expiry/skew, nonce lifecycle, backend/transaction binding, extension/version requirements, error handling, and operational failure mode. Do not assume an extension is installed or safe merely because it exists. No plaintext key, private key, or unverified JWT may be placed in a caller-readable table or custom setting.

If the chosen database verification mechanism cannot provide robust transaction/session binding and replay protection, stop and redesign the broker/database interface rather than weakening the invariant.

## Transaction and pooler protocol constraint

The challenge must be issued and consumed inside the same explicit PostgreSQL transaction and on the same backend. The application must:

1. Begin an explicit transaction on a checked-out connection.
2. Ask PostgreSQL to create a cryptographically random one-time challenge bound to the current backend PID and top-level transaction ID; the challenge function must not accept a tenant or subject as authoritative input.
3. Send the challenge and transaction/session binding to the authenticated broker while keeping that transaction open and the connection pinned.
4. Receive the broker-signed assertion, then submit it to the database verifier on that same connection before committing.
5. Commit only after verification and the protected operation succeed; otherwise roll back and discard the transaction context.

This protocol rules out autocommit-style split calls where challenge issuance and verification land in separate transactions. Transaction-pooling proxies may be compatible only if they pin the backend for the entire explicit transaction and preserve the required transaction semantics; this must be tested against each supported pooler/configuration. Session-pooling assumptions must not be silently imposed on shared SaaS deployments.

The challenge record, its one-time consumption, and the verified identity binding must participate in the same transaction. A rollback must remove the provisional challenge/consumption/binding together; a committed binding must be keyed to a transaction identifier that cannot be reused by a later borrower and must not authorize a subsequent transaction on the same backend. The verifier and RLS helper must fail closed if the current backend/transaction has no valid binding. Pool reset/check-in tests must prove that no state leaks, including under cancellation and rollback.

The broker network round trip occurs while a database transaction is open, so the prototype must measure lock/connection occupancy and define a strict broker timeout. If this creates unacceptable pool pressure, redesign the protocol without weakening the same-transaction binding or allowing an application-supplied identity response to become trusted by itself.

## Migration and implementation sequence

1. Inventory every tenant/actor GUC, RLS policy, SECURITY DEFINER function, trigger, table owner, schema owner, grant/default privilege, role membership, BYPASSRLS path, and runtime query in the complete integration diff.
2. Build the minimal broker-to-PostgreSQL verifier prototype and adversarial tests. Include two independent tenants and at least two actor types.
3. Add protected trust-anchor/key metadata and replay/nonce state with dedicated owners and explicit lifecycle operations.
4. Add one canonical identity-verification helper and migrate all RLS policies and SECURITY DEFINER functions to it. Avoid duplicate, subtly different identity logic.
5. Remove or constrain legacy tenant/actor GUC use. Legacy settings may be supplied maliciously in tests and must never change the verified identity.
6. Update Rust repositories and pool integration so every operation obtains a broker assertion for the exact transaction/session and fails closed on missing, invalid, expired, replayed, revoked, wrong-audience, wrong-tenant, wrong-subject, or pool-reused assertions.
7. Revoke unnecessary direct table privileges and audit all function owners, search paths, grants, schema privileges, role memberships, and RLS bypasses.
8. Update deployment docs and operational runbooks for broker availability, key rotation, revocation, clock skew, pool lifecycle, incident response, and dedicated/sovereign profiles.

## Required adversarial acceptance tests

Run as actual non-owner, non-superuser, non-BYPASSRLS runtime logins. Do not simulate identity by changing SET ROLE or aegis.* settings under a privileged session_user.

- Tenant A assertion cannot read or mutate tenant B rows across every RLS-protected table.
- Setting every legacy tenant/actor GUC to tenant B does not alter tenant A's verified identity.
- Missing, malformed, modified, forged, expired, not-yet-valid, revoked, wrong-issuer, wrong-audience, wrong-subject, and wrong-backend assertions are denied.
- Replaying a valid assertion in a second transaction or another backend session is denied.
- Concurrent attempts to consume one nonce cannot both succeed.
- Pool checkout/check-in, rollback, cancellation, timeout, connection reset, and reconnect cannot leak identity to another borrower.
- Approval, revocation, enqueue, worker claim, completion, retry, audit append, verifier-profile allocation, and all other SECURITY DEFINER entry points enforce the same verified identity.
- Runtime roles cannot read key material, alter trust anchors, disable RLS, assume privileged roles, create shadow objects in searched schemas, or bypass verifier functions.
- Empty-database migration, supported upgrade migration, restart, key rotation, revocation, and broker outage tests pass.

## Release gates

- PR #177 acceptance criteria are met and independently reviewed by a PostgreSQL security specialist.
- The prototype and final implementation have repeatable tests on the supported PostgreSQL versions.
- All relevant CI workflows pass on the final exact head SHA.
- The complete migration/runtime diff receives security review; a green CI run alone is not sufficient.
- PR #175 remains draft until the identity blocker and all other integration gates are cleared. No production-ready or independently verified claim is made before evidence exists.

## Explicit non-claims

This plan is not an implemented security fix, cryptographic certification, penetration-test report, or production deployment approval. The approved decision is the shared-pool trusted-broker architecture direction; the exact database verification primitive remains subject to a working prototype and independent review.