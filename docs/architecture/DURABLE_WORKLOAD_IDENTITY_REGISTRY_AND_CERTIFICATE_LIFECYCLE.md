# Durable Workload Identity Registry and Certificate Lifecycle

**Status:** design proposal; not an implementation or production PKI approval.  
**Scope:** tenant-isolated persistence and lifecycle controls for workload identities consumed by the experimental authenticated-TLS identity boundary.

## 1. Security boundary

A workload principal may be derived only after the TLS stack has completed certificate-path validation using an explicitly configured trust policy and mandatory client authentication. The identity layer must consume the authenticated peer certificate from that completed connection; it must never accept a caller-supplied SAN, tenant, principal, issuer, serial number, or fingerprint as proof of identity.

The existing test helper demonstrates SAN extraction and an in-memory mapping. It is not production middleware. The durable design strengthens that mapping: a SAN match alone is insufficient. The validated certificate must also match an active, tenant-scoped certificate registration and an active issuer/trust-domain policy.

The model, agent, request body, job payload, and arbitrary gateway headers are never identity authorities.

## 2. Identity naming and registration

Retain the currently documented exact DNS SAN profile for the first implementation; do not silently switch to SPIFFE IDs. A future SPIFFE profile requires a separate decision and conformance tests.

A workload registration is scoped by tenant ID, environment, canonical exact DNS SAN, workload subject/principal ID, issuer/trust-domain registration, certificate serial number, and SHA-256 certificate fingerprint. A SAN match alone is insufficient: the actual presented leaf certificate must match its active registration.

Store only public certificate metadata and fingerprints. Never store workload private keys, PKCS#8 material, provider secrets, or ticket keys in this registry.

## 3. Proposed relational records

### 3.1 Trust issuers

An issuer record represents an explicitly trusted CA or trust anchor for one tenant/environment/deployment trust domain. It includes stable issuer ID, tenant ID, environment, trust-domain identifier, certificate fingerprint, public certificate/anchor reference or protected configuration reference, status, validity bounds, and lifecycle version.

Trust roots must not be shared implicitly across tenants, environments, or sovereign customer deployments. Any shared issuer requires explicit reviewed trust-domain configuration and must not bypass tenant-scoped workload registration.

### 3.2 Workload certificates

Each certificate registration includes tenant ID, workload ID, principal subject ID, environment, canonical DNS SAN, issuer ID, certificate serial, SHA-256 leaf fingerprint, certificate not-before/not-after timestamps, registration status (pending, active, revoked, expired, disabled), activation/revocation/disable timestamps and reason codes, record version, timestamps, and actor metadata.

Use composite tenant-scoped foreign keys to issuer and workload records. Enforce uniqueness for a certificate fingerprint within its tenant/trust domain and prevent rebinding one certificate to a different tenant or principal. A workload may have multiple certificate records during an explicitly bounded rotation overlap. A certificate must not be active outside its certificate or registration validity interval.

### 3.3 Append-only lifecycle audit

Record registration, activation, rotation-start, rotation-complete, revoke, disable, re-enable, issuer-disable, and trust-root-change events. Include tenant, actor, workload/issuer identifiers, timestamp, correlation ID, reason code, and before/after version references. Audit events are append-only; application roles receive no UPDATE/DELETE/TRUNCATE privileges.

## 4. Authentication and lookup algorithm

For every new authenticated connection and every privileged request:
1. Require a completed TLS 1.3 handshake under the configured profile and mandatory client-certificate verifier.
2. Require the validated peer certificate chain from the TLS connection.
3. Parse the leaf certificate and derive canonical exact DNS SAN, serial number, and SHA-256 fingerprint from certificate bytes. Reject wildcard, noncanonical, ambiguous, or out-of-profile SANs.
4. Confirm the certificate path was validated to the intended issuer/trust domain. Registry lookup never substitutes for path validation.
5. Establish tenant context from the trusted server-side authentication boundary; never accept tenant context from the SAN, request, model, or worker message alone.
6. In a tenant-scoped transaction, require an active issuer and active workload-certificate registration matching tenant, environment, SAN, issuer, serial, and fingerprint.
7. Check certificate and registration validity windows and current revocation/disable state. Fail closed on missing, stale, or unavailable lifecycle state.
8. Return a typed authenticated workload principal whose fields cannot be constructed by untrusted callers.

The current in-memory `HashMap<String, WorkloadBinding>` is a test fixture only, not the production registry contract.

## 5. Revocation freshness and failure behavior

Revocation and disable state must be checked against authoritative server-side state for every privileged request, or through a deliberately bounded cache with documented maximum staleness and reliable invalidation. The first implementation should use an authoritative database read in the request authorization path rather than introduce an unproven cache.

If the registry/database is unavailable, tenant context is missing, issuer state is stale, or revocation freshness cannot be established, privileged authentication/authorization fails closed. Never fall back to SAN-only acceptance, stale cached identity, another tenant's registry, or a different trust domain.

Certificate expiry is enforced from validated certificate and registration validity bounds. Revocation of a certificate, workload, issuer, or trust root must prevent subsequent privileged requests after the authoritative state change commits.

## 6. Rotation and emergency response

1. Provision a new certificate registration as pending.
2. Validate issuer, tenant, environment, SAN, serial, fingerprint, and validity bounds.
3. Activate through an authorized control-plane action.
4. Permit old/new overlap only within an explicit bounded interval recorded in policy and audit.
5. Revoke/expire the old registration at overlap completion and verify rejection on the live authorization path.

No automatic renewal or trust expansion is implied by a successful TLS handshake. Emergency controls must disable an individual certificate, workload, issuer, or tenant/environment trust domain. Re-enablement requires an explicit authorized action and a new lifecycle event.

Numeric certificate lifetime, overlap duration, any cache freshness bound, and revocation propagation SLA remain deployment-specific and must be selected from the target PKI/operations threat model before production use.

## 7. Tenant isolation and database controls

Follow the existing PostgreSQL reference pattern:
- Composite tenant-scoped primary/foreign keys.
- Row-Level Security enabled and forced on every tenant-owned issuer, certificate, and lifecycle table.
- Transaction-local `aegis.tenant_id` set only by trusted server-side code; missing context denies access.
- Tenant ID never comes from a request/model/job parameter.
- Application roles do not own tables and cannot bypass RLS.
- Append-only audit enforcement and least-privilege grants.

Add negative integration tests proving tenant A cannot read, activate, revoke, rotate, or infer tenant B's registrations, issuers, or audit events. Test cross-tenant foreign-key attempts and ensure a valid certificate from another tenant cannot authenticate in the current tenant context.

PostgreSQL is the initial reference implementation. Any MySQL implementation must pass equivalent tenant-isolation and lifecycle conformance tests before being called first-class.

## 8. Required tests before implementation acceptance

- Valid registered leaf certificate maps to exactly one tenant/principal/environment.
- Same SAN with wrong issuer, serial, or fingerprint is rejected.
- Trusted but unregistered certificate is rejected.
- Expired certificate/registration is rejected.
- Revoked or disabled certificate is rejected on the next privileged request.
- Disabled workload, issuer, trust root, or tenant/environment is rejected.
- Missing/stale tenant context and unavailable registry fail closed.
- Cross-tenant read/write/activation/revocation and foreign-key attempts fail.
- Rotation overlap accepts only explicitly registered old/new certificates and ends at the configured bound.
- Old certificate is rejected immediately after revocation.
- Audit events are append-only and capture actor, reason, and correlation metadata.
- No private key or secret material is persisted or emitted in logs.
- Database restart/failover and transaction rollback do not resurrect revoked registrations.

Use isolated lab certificates and a real PostgreSQL integration database. Unit tests alone are insufficient for RLS, transaction context, foreign-key, and lifecycle behavior.

## 9. Explicit non-goals and open decisions

This design does not select or implement a CA, SPIFFE/SPIRE, OCSP, CRL distribution, certificate issuance automation, hardware-backed key custody, customer PKI integration, gateway deployment, or production trust-root distribution. Those require separate evidence-based decisions.

The database registry is not itself a certificate-path validator. TLS verifier and trust-root configuration remain responsible for chain validation; the registry adds tenant/workload registration, lifecycle, and current revocation state.

No production, classified, military procurement, FIPS-validated, or independently assured claim is supported. Independent cryptographic/protocol review and deployment-specific PKI/gateway evidence remain mandatory.
