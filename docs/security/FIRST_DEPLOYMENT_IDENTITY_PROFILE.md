# First Deployment Identity Profile

**Status:** approved architectural direction for the first deployment profile; implementation and provider validation remain pending.
**Scope:** initial shared-pool PostgreSQL SaaS profile for SNARG-PQ. This decision does not authorize production deployment or migration conversion.

**Canonical schema decision:** `AUTHORITY_SCHEMA_RECONCILIATION_DECISION.md` is authoritative for the logical identifier and schema mapping. The canonical namespace is `snarg_control`; tenant keys remain opaque bounded text and internal principal/membership/role/permission identifiers remain opaque keys (the prototype currently uses identity-generated bigint values). Do not infer UUIDs from the earlier conceptual schema draft or promote `aegis_authority` migration 0015.

## Decision

The first deployment profile will use:

1. **Vendor-neutral OIDC authentication for human principals.** The broker validates tokens against explicitly configured issuer and audience values, accepted signing algorithms and keys, token lifetime, and required nonce/authentication policy. The immutable principal key is the validated issuer + subject pair; email and display name are descriptive attributes only.
2. **Workload identity for services and workers.** Prefer SPIFFE-compatible workload identities where the deployment supports them. A narrowly scoped mutually authenticated service credential may be used only as a documented deployment-specific adapter with rotation and revocation. Workload identity is not inferred from request headers, environment variables, tenant IDs, or SQL settings.
3. **A dedicated `snarg_control` authority for tenant and authorization state.** This is the authoritative source for tenant lifecycle, principal mapping, memberships, role/scope assignments, and operation-level permissions for this profile. It is separate from application-owned tenant data and is accessed only through narrowly privileged broker/control-plane paths.
4. **Out-of-band bootstrap of the first privileged operator.** No self-service first-admin claim, default tenant administrator, magic email domain, or implicit trust based on being the first user. Bootstrap must be performed by a deployment operator through a documented, auditable procedure.
5. **Broker-controlled authorization and signing.** The broker authenticates the principal, resolves active tenant membership and operation permission from `snarg_control`, and only then requests a short-lived assertion signature. The client-supplied tenant is a requested resource, never evidence of membership.
6. **External signing-key custody.** Production private keys remain outside PostgreSQL and application configuration, in a deployment-approved KMS/HSM or equivalent signing service. PostgreSQL receives only public verification material.

## Initial authority model

The initial logical model must represent:

- **Principal:** immutable issuer + subject for humans, or immutable workload identity URI for services/workers; lifecycle state and audit metadata.
- **Tenant:** stable tenant identifier and explicit active/suspended/closed lifecycle.
- **Membership:** principal-to-tenant relationship with active/suspended/revoked state and lifecycle timestamps.
- **Role and permission catalogue:** SNARG-PQ-owned stable resource/action keys, versioned with product releases; assignments are scoped to a tenant and principal or workload.
- **Authorization decision:** requested tenant, operation, actor class, policy/catalogue version, decision outcome, and correlation/audit identifier.

The verified actor class (`human`, `service`, or `worker`) must match the immutable class stored for the resolved authority principal. The bridge must fail closed on mismatch; it must not drop actor class between assertion verification and authority evaluation. Each decision must be durably recorded or correlated with an append-only audit event and include a server-generated decision ID, current policy/catalogue version, exact operation, tenant, and outcome. Current authority state is checked online in the protected transaction; version/epoch fields are additional stale-decision defenses, not substitutes for that check.

A principal may belong to multiple tenants. Authorization is evaluated for the exact tenant and operation on every assertion issuance. Unknown or inactive tenants, suspended principals, missing/revoked membership, unknown permissions, and insufficient scope deny by default. No positive authorization cache is enabled in the initial profile.

The initial role model supports multiple active roles and unions their explicitly granted permissions. It does not introduce per-user deny overrides or a default tenant-admin role. High-impact administrative operations require dual control where supported; break-glass access is separate, time-limited, strongly authenticated, and independently audited.

## Database and service boundaries

- The broker is the only normal runtime component allowed to translate authenticated identity plus an authorization decision into a database assertion.
- Application services cannot read signing keys or call a generic arbitrary-claims signing endpoint.
- PostgreSQL verifier roles and protected authority objects use dedicated least-privilege ownership; runtime roles are not owners, superusers, BYPASSRLS roles, or members of protected owner roles.
- The verified identity is bound to the same backend and top-level transaction as the protected operation. The legacy caller-settable `aegis.tenant_id` and actor GUCs are not accepted as identity.
- Tenant membership and authorization changes are committed with their corresponding authority audit record in the same transaction.
- Security audit events are exported to an independently administered append-only destination; database-local audit rows alone are not the sole evidence source.
- If the identity provider, authority database, policy evaluation, signing service, verifier, or required audit dependency is unavailable or ambiguous, the broker/verifier fails closed.

## Assertion profile

The implementation must use the already specified SNARG-PQ tenant assertion v1 binary wire format and its domain-separated signature input. The PostgreSQL vector CI proves the published positive vector can be verified by the pinned experimental pgsodium build; it does not approve pgsodium as a production provider.

Assertions are short-lived (maximum 60 seconds), bound to a one-time challenge, audience, backend PID, and top-level transaction ID, and consumed atomically. A new authorization decision is required for each issuance. The deterministic encoder/parser must reject malformed, oversized, duplicate, unknown, expired, future-issued, wrong-audience, wrong-issuer, wrong-actor, revoked-key, mismatched-challenge, and replayed assertions.

## Deployment profile and unresolved choices

This decision selects the architecture, not every implementation dependency. Before production implementation, record and test:

- The first supported OIDC issuer(s), token type, algorithms, key-discovery/rotation behavior, and required authentication-strength policy.
- Whether SPIFFE/SPIRE is available in the first deployment; otherwise select and document the workload-identity adapter and its rotation/revocation process.
- The concrete KMS/HSM/signing service and its availability, key rotation, emergency revocation, and audit behavior.
- The supported PostgreSQL versions and managed/self-hosted provider matrix, including whether the chosen verifier primitive is supported and maintained.
- Connection pooler modes and exact backend-pinning behavior, including cancellation, rollback, timeout, disconnect, concurrency, and connection reuse.
- Authority schema ownership, provisioning workflow, tenant invitation/SCIM/IdP group mapping, operator enrollment, dual-control coverage, and disaster recovery.
- Independent append-only audit destination and its outage/fail-closed policy.

Do not silently select a cloud-specific IdP, KMS, or PostgreSQL extension by implication. Provider choices require explicit deployment evidence and a documented support matrix.

## Implementation sequence and release gates

1. Implement and review the canonical `snarg_control` logical model from `AUTHORITY_SCHEMA_RECONCILIATION_DECISION.md`, including actor-class binding, lifecycle, tenant-aware assignments, decision/audit records, and transactional authorization versions.
2. Implement migrations and catalog-level privilege tests for the authority schema using dedicated NOLOGIN/NOSUPERUSER/NOBYPASSRLS owners.
3. Implement OIDC and workload-identity authentication adapters with negative credential tests.
4. Implement membership and operation authorization with denial tests for cross-tenant, suspended, revoked, inactive, and insufficient-scope cases.
5. Implement the broker with external signing-key custody, rotation/revocation, audit, rate limits, and strict timeouts.
6. Complete independent Rust/PostgreSQL wire-format conformance and verifier-provider evaluation.
7. Integrate transaction-bound identity into all affected RLS policies, SECURITY DEFINER routines, migrations, and repository paths as one reviewed security change.
8. Run the complete adversarial matrix on supported PostgreSQL and pooler profiles, capture live ACL/role attestation, and obtain independent PostgreSQL security review.

**Release status:** not production-ready. PR #179 remains an isolated experimental verifier prototype. This profile does not authorize merging it, promoting its DDL into production migrations, changing `main`, or deploying to customer infrastructure.
