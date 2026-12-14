# Durable Workload Identity and Certificate Lifecycle

**Status:** design contract for the experimental AEGIS-PQ identity boundary.  
**Scope:** persistent workload registration, certificate-to-principal binding, revocation, rotation, and emergency disable.  
**Not approval:** this document does not establish production PKI, certificate issuance, gateway integration, or independent security assurance.

## 1. Security objective

A workload principal is derived only after the TLS implementation has authenticated the peer certificate chain against an explicitly configured trust domain. The authenticated leaf certificate is then mapped to a server-controlled, tenant-scoped workload registration. A SAN string by itself is never proof of identity.

The authorization path is:

1. Complete TLS handshake with mandatory peer-certificate verification.
2. Enforce the configured TLS version and negotiated key-exchange profile.
3. Obtain the peer leaf certificate and verified chain from the TLS connection.
4. Validate the certificate's issuer/trust domain, validity interval, and applicable revocation state.
5. Parse the leaf SAN and require the exact canonical workload identifier registered for that tenant and environment.
6. Resolve an active certificate record and active workload record in durable server-side state.
7. Derive tenant and principal from that record; do not accept either from request fields, headers, model output, or caller-supplied SAN text.
8. Re-check current workload/certificate status and authorization for every privileged request. If the registry or its freshness guarantee is unavailable, deny.

The current exact DNS SAN profile remains the selected identity naming convention for this increment. SPIFFE/SPIRE may be evaluated later, but is not adopted by this design.

## 2. Persistent data model

Implement the following PostgreSQL reference tables under `aegis_authority`. Every tenant-owned table has a non-null `tenant_id`, composite tenant-scoped keys/foreign keys, and forced row-level security using transaction-local `aegis.tenant_id`.

### 2.1 `workload_trust_domains`

One trust-domain record per tenant and deployment environment.

Required fields:
- `tenant_id`, `trust_domain_id` (composite primary key)
- `environment` (for example `prod`, `staging`, or a customer-managed environment identifier)
- `issuer_id` and issuer certificate/public-key fingerprint
- trusted root/intermediate certificate fingerprints and public certificate material or immutable references to it
- `status`: `pending`, `active`, `disabled`, or `revoked`
- `not_before`, `expires_at`, `created_at`, `updated_at`, `row_version`

Trust anchors are public material. Private CA keys are never stored in this database. Trust domains must not be shared implicitly across tenants, environments, or sovereign customer deployments. Any intentional shared trust root requires an explicit, separately reviewed trust-domain design.

### 2.2 `workload_identities`

The durable workload principal record.

Required fields:
- `tenant_id`, `workload_id` (composite primary key)
- `trust_domain_id`, `environment`
- `canonical_dns_san` (exact lowercase FQDN; unique within tenant and environment)
- `principal_subject_id` and `principal_type` (service or agent)
- `status`: `pending`, `active`, `suspended`, `disabled`, or `revoked`
- `not_before`, optional `expires_at`, `created_at`, `updated_at`, `row_version`

The registry owns the mapping from SAN to tenant/principal. A certificate SAN never selects its own tenant. Reject wildcard names, uppercase names, trailing dots, multiple DNS SANs where the profile requires exactly one, and names not explicitly registered.

### 2.3 `workload_certificates`

One row per issued certificate identity. Store public certificate metadata only.

Required fields:
- `tenant_id`, `certificate_id` (composite primary key)
- `workload_id`, `trust_domain_id`, `environment`
- `issuer_fingerprint`, `serial_number`, `leaf_certificate_sha256`
- `canonical_dns_san`
- `not_before`, `not_after`, `issued_at`, `registered_at`
- `status`: `pending`, `active`, `retiring`, `revoked`, `expired`, or `disabled`
- optional `supersedes_certificate_id`, `revoked_at`, `revocation_reason`
- `row_version`

Enforce uniqueness for the certificate fingerprint and issuer/serial within the appropriate trust-domain scope. Enforce composite foreign keys so a certificate cannot reference a workload or trust domain from another tenant or environment. Never persist private keys, TLS session secrets, ticket keys, or provider credentials in these tables.

## 3. Certificate acceptance rules

A certificate is accepted only when all of the following hold:

- The TLS stack reports a completed handshake and supplies a peer chain.
- The configured verifier has validated the chain to an active trust anchor for the expected tenant/environment trust domain. Parsing a certificate with an X.509 library is not chain validation.
- The certificate is within its validity interval using a trusted server clock.
- The issuer and trust domain are active and match the configured deployment environment.
- The leaf fingerprint and issuer/serial identify a registered certificate record.
- The leaf SAN exactly matches the workload identity record.
- Both certificate and workload identity are active and not disabled, revoked, or expired.
- The certificate is not outside any explicitly bounded rotation overlap.
- The TLS profile is the configured approved profile; no classical downgrade or unapproved resumption mode is accepted.

A self-signed lab certificate is acceptable only in an explicitly isolated test trust store. It must never become an implicit production trust anchor.

## 4. Revocation and freshness

Revocation is an authorization input, not an asynchronous cleanup task.

- A certificate revocation, workload disable, or trust-domain disable must block the next privileged request.
- The first implementation must perform an authoritative durable-state check for every privileged request. Do not add a cache until its maximum staleness, invalidation, and fail-closed behavior are separately specified and tested.
- Registry/database errors, missing tenant context, stale trust-state evidence, or inability to determine revocation status must deny access.
- Expiry is checked at request time, not only by a background expiry job.
- Revocation records and lifecycle events are append-only evidence. Current status may be updated transactionally, while the event history is immutable.
- Issuer/trust-domain disable must invalidate every certificate beneath that trust domain for subsequent requests.

CRL/OCSP integration is not selected by this design. The first implementation uses the durable local registry as the authoritative application revocation source, while chain validation remains the TLS verifier's responsibility. The production PKI profile must separately define how external issuer revocation is obtained and enforced.

## 5. Rotation and overlap

Rotation is an explicit state transition, not an implicit SAN rebind.

1. Register a new certificate as `pending` against the existing workload and active trust domain.
2. Validate issuer, serial, fingerprint, SAN, and validity metadata before activation.
3. Activate the new certificate with an explicit bounded overlap window.
4. Mark the previous certificate `retiring` with a fixed `not_after` acceptance cutoff.
5. At or after the cutoff, reject the previous certificate even if its X.509 `notAfter` is later.
6. Record each transition in the append-only lifecycle audit.
7. Emergency revocation overrides overlap immediately.

No default overlap duration is chosen here. It must be deployment-specific, short, documented, and tested against clock skew and renewal automation. A certificate cannot be moved between tenants, workloads, environments, or trust domains by editing its SAN mapping.

## 6. Emergency disable

Provide independently auditable operations to disable:
- one certificate,
- one workload identity,
- one issuer/trust domain,
- all workload identities for one tenant/environment.

Disable is fail-closed and effective for the next privileged authorization check. Re-enable requires an explicit authorized administrative action, a reason, and a new audit event. Re-enabling a revoked certificate is prohibited; issue and register a replacement certificate instead.

## 7. Audit contract

Add append-only `workload_identity_audit_events` with:
- tenant and optional workload/certificate/trust-domain references
- event type (registered, activated, rotated, retiring, revoked, expired, disabled, re-enabled, trust-domain changed)
- actor type and server-verified actor subject
- timestamp, correlation ID, reason code, and before/after version identifiers
- non-secret evidence metadata

The database role used by the application must not own the audit table and must not receive UPDATE, DELETE, or TRUNCATE privileges. A mutation-rejecting trigger is defense in depth. Do not log private keys, bearer tokens, full TLS secrets, or raw credential material.

## 8. Tenant isolation and transaction rules

- Apply `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` to all new tenant tables.
- Use `USING` and `WITH CHECK` policies bound to `nullif(current_setting('aegis.tenant_id', true), '')`.
- Set tenant context transaction-locally from verified server-side actor context, never from request/model/job input.
- Use composite tenant-scoped foreign keys for workload, certificate, and trust-domain relationships.
- Every lifecycle mutation and its audit event commit atomically.
- Missing tenant context or a cross-tenant reference must fail closed.
- Keep MySQL compatibility as a separate conformance implementation; PostgreSQL RLS semantics must not be assumed to exist in MySQL.

## 9. Required tests before implementation acceptance

Database and repository:
- migrations apply cleanly and are repeatable under the repository's migration policy;
- RLS denies reads/writes with missing tenant context and denies cross-tenant access;
- composite foreign keys reject cross-tenant and cross-environment references;
- certificate fingerprint and issuer/serial uniqueness hold;
- audit UPDATE/DELETE/TRUNCATE is denied to the application role;
- lifecycle mutation and audit insertion are atomic.

Authentication and lifecycle:
- valid trusted certificate maps to the registered tenant/principal;
- trusted but unknown certificate is rejected;
- wrong issuer, trust domain, environment, SAN, fingerprint, serial, or workload is rejected;
- expired, pending, revoked, disabled, or retiring-past-cutoff certificate is rejected;
- workload and trust-domain disable reject all affected certificates;
- revocation between two requests blocks the second request;
- rotation accepts both certificates only during the explicit overlap and rejects the old one at cutoff;
- emergency revocation overrides overlap;
- registry outage, stale state, and missing tenant context fail closed;
- no caller-supplied tenant or principal can override the registry result.

## 10. Delivery sequence and non-goals

1. Review this contract and resolve any schema naming or lifecycle gaps.
2. Add PostgreSQL migration and RLS policies.
3. Add repository methods for registration, activation, rotation, revocation, disable, and current-state lookup.
4. Replace the in-memory test registry with a database-backed test implementation while preserving the authenticated TLS connection boundary.
5. Add migration smoke and PostgreSQL integration tests, including revocation between requests and rotation overlap.
6. Add equivalent MySQL conformance coverage before claiming MySQL support for workload identity.
7. Integrate with an actual certificate issuer and deployed gateway only after issuer, trust-root, key custody, renewal, revocation, and network topology are selected and independently reviewed.

Out of scope: private-key generation/storage, CA operation, automatic certificate issuance, SPIFFE/SPIRE adoption, CRL/OCSP policy, production gateway deployment, detached response signatures, and production security/certification claims.

**Acceptance status:** design only. No production identity lifecycle is implemented or approved by this document.
