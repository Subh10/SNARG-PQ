# SNARG-PQ Tenant Authority — Initial Decision Record

**Status:** proposed implementation defaults for security review; not an executable migration.
**Branch:** `security/tenant-authority-contract`
**Parent schema proposal:** `docs/security/SNARG_PQ_TENANT_AUTHORITY_SCHEMA_REVIEW.md`
**Decision scope:** resolve the open schema semantics sufficiently to build a disposable prototype without silently weakening the production trust boundary.

## Decisions proposed

### D1. Principal tenancy
A principal may hold memberships in multiple tenants. This is required for legitimate human administrators and shared service identities, but every authorization decision is scoped to exactly one requested tenant and one operation. A membership in tenant A never implies membership in tenant B. Workload identities should normally be tenant-dedicated; cross-tenant workload membership requires an explicit provisioning record and elevated audit visibility.

Issuer namespaces are exact and configured. Human principal keys are the verified OIDC issuer plus exact `sub`; workload keys are the configured trust domain plus canonical SPIFFE ID. Email and display names are never identity keys.

### D2. Role composition
Multiple active roles may be assigned concurrently. Effective permissions are the union of permissions from all currently active roles and assignments. The first profile has no implicit deny role and no arbitrary per-user permission override. Any future deny/exception model must define precedence explicitly and receive a separate security review. Role assignment cannot grant permissions outside the tenant's allowed role ceiling.

### D3. Permission catalogue lifecycle
Permission keys are product-owned, stable resource/action identifiers. Catalogue changes are versioned and shipped with application releases. Additive permissions do not automatically grant access because a principal must receive a role that includes them. Removing or changing the meaning of an existing permission requires a migration and compatibility review; never silently reinterpret a key. Unknown or inactive permissions deny.

### D4. Administrator bootstrap and recovery
No default tenant administrator, shared password, magic email domain, or self-service first-admin claim is permitted. Initial organization bootstrap must use an out-of-band, deployment-specific operator enrollment with strong authentication and an auditable change ID. High-impact actions—initial owner assignment, owner replacement, emergency tenant recovery, trust-anchor changes, and key rotation—require dual control by two distinct authorized administrators where the deployment can support it. A documented break-glass procedure may bypass normal availability dependencies but must be time-limited, separately authenticated, logged to an independent append-only sink, and reviewed after use. The exact enrollment mechanism is deployment-specific and must be completed before production launch.

### D5. Revocation consistency
The first production profile performs an authoritative membership/principal/tenant/permission check for every assertion issuance. Do not cache positive authorization decisions across assertion requests in the initial implementation. Revocation must prevent issuance on the next completed authoritative read. An assertion already issued remains valid only for its short, bounded lifetime and is additionally subject to database-side key/trust-anchor revocation checks where supported. Initial assertion lifetime target: no more than 60 seconds, with explicit clock-skew policy and emergency key disable. This target is a design constraint, not a claim that the current prototype enforces it.

If the authority store is unavailable or the read is stale/ambiguous, new assertions fail closed. Any future cache must state and test a strict maximum revocation propagation bound and invalidation behavior.

### D6. Audit durability
Write authority changes and their audit event in the same database transaction. Authorization denials and assertion issuance decisions must also be auditable without logging bearer credentials or private material. Export audit records to an independently administered append-only destination for tamper-evident retention; local database append-only grants are not sufficient against a database superuser. Audit export failure must alert and follow a documented bounded-buffer/fail-closed policy for high-impact changes.

### D7. PostgreSQL names and ownership
Use schema `snarg_control` for the authority model. Reserve dedicated NOLOGIN owner roles (initial proposed names: `snarg_control_owner`, `snarg_identity_verifier_owner`, `snarg_authority_provisioner`). All must be NOSUPERUSER and NOBYPASSRLS. Runtime application and broker login roles must not be members of these owner roles and must not own protected objects. Exact role creation and grants must be reconciled with the repository's migration executor and each supported managed PostgreSQL provider before executable SQL is committed.

The authority schema is not directly writable by application runtime roles. Expose narrowly scoped broker/provisioning interfaces. Fixed safe search paths, schema-qualified object references, explicit REVOKE FROM PUBLIC, and explicit least-privilege grants are mandatory.

## Prototype gates before executable migration

1. Verify the supported PostgreSQL versions and managed-provider extension capabilities. Stock `pgcrypto` does not supply general public-key signature verification; do not assume it can verify an asymmetric broker assertion.
2. Demonstrate a real non-owner runtime login cannot read or mutate authority tables, assume owner roles, or bypass the verifier.
3. Demonstrate two-tenant isolation and a multi-tenant principal with explicit memberships, including revocation races.
4. Demonstrate concurrent role assignment/revocation semantics and audit atomicity.
5. Demonstrate dual-control bootstrap/recovery in the chosen deployment profile.
6. Demonstrate bounded assertion expiry, key disable/rotation, and fail-closed behavior during authority-store or broker outage.
7. Reconcile the new authority schema with all existing RLS and SECURITY DEFINER call paths; no historical migration is edited in place.

## Explicitly unresolved deployment gates

- Concrete OIDC and SPIFFE trust domains and supported claim/subject validation policy.
- Out-of-band bootstrap and break-glass operator enrollment mechanism.
- Independent audit sink, retention, and export-failure policy.
- Supported PostgreSQL/provider matrix and database verifier primitive.
- KMS/HSM or self-hosted key service integration, custody roles, and rotation ceremony.
- Exact pooler topology and proof that challenge issuance and assertion verification use the same pinned backend and top-level transaction.

These are deployment/security design gates, not reasons to invent provider-specific configuration in the schema. Do not call the schema production-ready until they are resolved and tested.

## Implementation boundary

This decision record authorizes a prototype and migration design review only. It does not authorize merging PRs, modifying `main`, changing historical migrations, deploying infrastructure, or enabling external connector execution. PR #178 and PR #179 remain reference drafts until their designs are reconciled with this contract and independently tested.
