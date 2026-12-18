# Atomic Workload Identity Gate for Privileged Dispatch

**Status:** implementation contract; not production approval  
**Scope:** experimental PostgreSQL/Rustls harness  
**Depends on:** durable workload registry (migration 0005), runtime resolver, durable execution lease and pre-dispatch authorization

## 1. Security objective

A privileged execution may enter `dispatching` only when, at the pre-dispatch decision point, all of the following are true:

1. The request is associated with a completed TLS 1.3 mutual-authentication handshake whose server-side verifier validated the peer certificate chain.
2. The negotiated key-exchange profile is exactly the configured hybrid profile (`X25519MLKEM768` in the current experiment).
3. The leaf certificate fingerprint and exact canonical DNS SAN resolve to one active workload identity in the authoritative tenant registry.
4. The issuer, workload, certificate, registration window, and certificate validity window are current and active.
5. The workload principal, tenant, and environment match the immutable execution intent and trusted server-side context.
6. The agent, invocation binding, grant version, operation, resource, lease owner, fencing token, and lease expiry are still valid.
7. All mutable registry and authorization checks participate in one PostgreSQL transaction, with row locks and a documented lock order, before the conditional `leased -> dispatching` transition.

A TLS-authenticated identity lookup performed earlier in the connection lifecycle is useful context, but is not sufficient by itself for this gate: certificate revocation or workload disablement may occur before dispatch.

## 2. Trusted inputs

The gate may accept only:

- A completed Rustls server connection configured with mandatory client-certificate verification and the deployment's explicitly configured trust roots.
- Tenant identity derived by trusted server-side routing/authentication code. Never accept tenant, environment, principal, certificate fingerprint, or workload ID from request JSON, model output, tool arguments, queue payload, or worker metadata.
- Expected environment from immutable deployment configuration.
- A claimed execution carrying its database-issued execution ID, lease owner, and fencing token.

The caller must not be able to construct a verified workload principal from strings. The principal used by the execution repository must be derived from the authenticated peer and the same tenant-scoped registry check used by the dispatch gate.

## 3. Required transaction sequence

The implementation should expose one repository operation, conceptually:

`begin_dispatch_with_authenticated_workload(peer, trusted_tenant, expected_environment, claim)`

It must:

1. Reject an incomplete handshake, absent peer certificate, wrong TLS version/group, malformed certificate, or non-canonical/ambiguous DNS SAN before opening the authorization path.
2. Derive the leaf SHA-256 fingerprint and exact SAN from the certificate on the completed server connection. Do not accept caller-supplied replacements.
3. Begin a PostgreSQL transaction and set transaction-local `aegis.tenant_id` from the trusted tenant context.
4. Lock and validate in a consistent order: workload trust issuer, workload identity, leaf certificate, agent, invocation binding, tool grant, then execution intent. If implementation constraints require a different order, document it and make every revocation/update path use the same order.
5. Verify issuer trust binding using a reviewed trust-anchor model. Do not assume that the root CA is present in the peer-presented chain: many valid TLS peers omit the root. The current experimental resolver's requirement that the issuer fingerprint occur in the presented chain is intentionally fail-closed but is not a general production PKI trust-anchor design.
6. Check tenant, environment, exact SAN, leaf fingerprint, active states, certificate validity, registration validity, issuer validity, principal subject, and workload status against current database state.
7. Verify that the execution intent's principal is the resolved workload principal and that its agent, invocation binding, grant version, operation, resource, and lease remain valid.
8. Conditionally transition only the matching leased execution with the current owner/fencing token and unexpired lease to `dispatching`.
9. Commit. On any missing row, mismatch, stale/revoked state, database error, lock timeout, or failed conditional transition, fail closed and do not invoke a dispatcher.

No network/provider I/O may occur while the database transaction is open. A successful state transition is not proof of exactly-once external execution. Provider idempotency, ambiguous-outcome reconciliation, and downstream fencing remain separate requirements.

## 4. Revocation and concurrency semantics

- Registry disable/revoke operations and the pre-dispatch gate must lock overlapping rows in a deterministic order.
- If revocation commits before the gate obtains/validates its locks, dispatch authorization must fail.
- If the gate obtains the relevant locks first, revocation must wait until the gate commits; the system must define that commit as the authorization linearization point.
- No positive identity cache may override authoritative registry state at this boundary.
- A database outage or inability to establish current registry state is denial, not cached allow.
- Certificate expiry and registration expiry are checked using database time.
- A certificate rotation overlap is permitted only when both registrations are explicitly active and within their configured windows; overlap policy and audit must be enforced by the control plane.

## 5. Trust-anchor boundary

The TLS stack's certificate verifier is responsible for path validation against configured trust roots. The registry must bind the verified issuer/trust domain to the tenant/environment without requiring an omitted root to be sent by the peer. The implementation must identify how the validated chain maps to a configured trust anchor (for example, a verifier-owned trust-domain identifier or a separately validated chain result). It must not treat an arbitrary certificate in the peer-provided chain as trusted merely because its fingerprint appears in the registry.

The current `workload_identity_repository.rs` checks that the registered issuer fingerprint occurs in the peer-presented chain. This is a bounded test-harness simplification, not an acceptable universal trust-anchor mapping. Production CA, PKI, OCSP/CRL, SPIFFE/SPIRE, and customer-managed trust-root choices remain open.

## 6. Required tests

PostgreSQL-backed tests must cover:

- Valid mTLS peer plus active registry and grant reaches `dispatching`.
- Missing client certificate, untrusted chain, wrong TLS profile, malformed certificate, wildcard/ambiguous/non-canonical SAN are denied.
- Cross-tenant registry, execution, and grant combinations are denied by tenant scoping and RLS.
- Certificate, workload, or issuer revocation committed before the gate prevents transition.
- Grant or invocation-binding revocation committed before the gate prevents transition.
- Concurrent revocation and dispatch demonstrate the documented lock/linearization semantics.
- Wrong principal subject, environment, SAN, fingerprint, execution owner, fencing token, or expired lease is denied.
- Registry/database unavailable, transaction failure, lock timeout, and missing tenant context fail closed.
- No dispatcher/provider call occurs on any denial or database error.
- Rotation overlap is bounded, auditable, and cannot cross tenant/environment trust domains.
- Tests do not use a superuser connection as the only proof of RLS enforcement; include a least-privilege tenant role.

## 7. Explicit non-goals and release gates

This contract does not approve:

- A production CA, PKI, trust-anchor distribution, certificate issuance/renewal/revocation service, or customer-managed PKI.
- A production gateway topology or deployment.
- External provider dispatch, payment execution, or exactly-once semantics.
- Detached response signatures or asynchronous response authentication.
- FIPS validation, classified/military readiness, defence certification, or procurement eligibility.
- Merge or production promotion of stacked experimental PRs.

Before production use, require implementation evidence on the real gateway and PKI, independent cryptographic/protocol review, operational key lifecycle evidence, and explicit maintainer approval.
