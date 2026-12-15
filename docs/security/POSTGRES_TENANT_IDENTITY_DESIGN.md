# PostgreSQL Tenant Identity Boundary — Design RFC

Status: proposed; security review required. This document does not authorize production deployment.

## Problem statement

The current PostgreSQL reference migrations use the caller-settable custom setting `aegis.tenant_id` in row-level security policies and privileged functions. A caller able to execute SQL in its database session can set a custom two-part PostgreSQL configuration variable. Therefore, the setting is application context, not authenticated identity. `SET LOCAL` changes lifetime, not trust.

The same concern applies to actor-like custom settings (for example `aegis.actor_subject_id`) wherever they are treated as proof of identity. A value supplied by the application must not become authenticated merely because it is transaction-local.

The issue affects the shared foundation, not one connector endpoint. The current integration migrations contain tenant-setting references in the RLS policies and/or functions across migrations 0003–0006, 0008–0009, and 0011–0014. The full source inventory must be repeated after every schema change.

## Security invariant

For every runtime SQL statement and every SECURITY DEFINER entry point:

- Tenant identity is derived from a database-authenticated principal or cryptographically verified by a trusted database boundary.
- A caller cannot change its tenant by setting a custom GUC, supplying a function parameter, changing a row value, or reusing a pooled connection.
- Actor identity is independently authenticated; tenant membership alone does not prove which human or workload initiated an action.
- RLS, function checks, and application authorization use the same trusted identity source.
- Runtime roles cannot bypass the invariant through ownership, BYPASSRLS, role membership, direct table grants, writable schemas, unsafe search paths, or callable helper functions.

## Proposed first production profile: database-authenticated principal mapping

For the first production reference profile, prefer a deliberately constrained model:

1. A trusted provisioning process creates a distinct PostgreSQL LOGIN principal for each authenticated human or workload identity that needs direct database access.
2. A protected mapping table binds the immutable database principal name (`session_user`) to exactly one tenant and one actor/workload subject.
3. The mapping table is owned by a dedicated NOLOGIN role, is not writable by runtime roles, and has no direct runtime SELECT grant.
4. A narrowly scoped, audited SECURITY DEFINER helper with a fixed search_path returns the tenant/subject binding for `session_user`. Its owner receives only the mapping-table privileges required; it must not be a superuser or BYPASSRLS role.
5. Every tenant RLS policy calls the trusted helper rather than reading `aegis.tenant_id`. Every SECURITY DEFINER function independently obtains tenant and actor identity from that helper and rejects caller-supplied identity parameters that do not match.
6. Runtime roles receive only required EXECUTE and table privileges. Audit every SECURITY DEFINER owner, function search_path, PUBLIC grant, schema CREATE grant, role membership, table owner, and RLS bypass.
7. Revocation disables the principal mapping and/or database login through a controlled administrative path. Mapping changes and credential lifecycle must be audited.

### Important deployment trade-off

This initial profile requires a distinct authenticated database principal per actor/workload (or another equally strong principal that is genuinely authenticated by PostgreSQL). A shared application database login cannot distinguish end users by reading `session_user`; all users behind that login collapse to the same database identity. Do not pretend an application-supplied actor string fixes this.

Connection pools must be identity-aware. A connection authenticated as one principal must never be lent to another principal. If the deployment cannot maintain this isolation, it must not use this profile as though it provides per-user identity.

## Alternative for pooled multi-tenant services

A shared database login can be supported only with a stronger trusted identity broker boundary. The broker must authenticate the caller, issue short-lived signed tenant/subject claims, and establish those claims through a database-verifiable mechanism whose signing key is inaccessible to runtime SQL callers. The database must verify signature, audience, expiry, issuer, tenant membership, and relevant actor/workload attributes before using the claims. Replay, rotation, revocation, key storage, extension availability, and transaction/pool binding require explicit design and independent review.

A plain custom GUC, `SET LOCAL`, caller-provided tenant parameter, or unverified JWT text is not this mechanism. Do not implement this alternative as an ad hoc SQL patch.

## Required migration and test work

- Inventory every tenant/actor GUC reference, RLS policy, SECURITY DEFINER function, trigger function, role, grant, schema owner, and table owner across all migrations and runtime SQL.
- Replace all security decisions based on caller-settable GUCs with the selected trusted identity helper.
- Ensure helper and privileged function owners are dedicated NOLOGIN, NOSUPERUSER, NOBYPASSRLS roles; verify FORCE ROW LEVEL SECURITY and function behavior under those roles.
- Remove broad default privileges and direct runtime table access where function-only access is intended.
- Test as non-owner, non-superuser, non-BYPASSRLS authenticated principals, not merely with `SET LOCAL ROLE` while retaining a privileged `session_user`.
- Create at least two independently authenticated tenant principals. Attempt to set tenant-A's session context to tenant-B and exercise SELECT, INSERT, UPDATE, DELETE, approval, revocation, enqueue, claim, completion, retry, and audit append paths.
- Verify role switching, `SET SESSION AUTHORIZATION` constraints, connection-pool reuse, transaction rollback, expired/revoked principal mapping, and SECURITY DEFINER calls.
- Confirm no principal can use a function argument or custom GUC to access another tenant.
- Run all migration smoke tests from an empty database and on the supported upgrade path.

## Acceptance criteria

The issue is not resolved until:

1. All tenant and actor identity sources are enumerated and justified.
2. No runtime authorization decision trusts caller-settable tenant or actor GUCs.
3. Negative cross-tenant tests prove changing every legacy GUC cannot change authenticated identity or expand access.
4. All SECURITY DEFINER functions, owners, search paths, grants, and RLS policies have been audited.
5. Tests pass with actual distinct database-authenticated principals and least-privilege runtime roles.
6. A PostgreSQL security reviewer independently reviews the migration and test design.
7. Deployment documentation accurately describes principal provisioning, connection pooling, rotation, revocation, and operational constraints.

## Explicit non-goals

This RFC does not claim that a database-principal mapping alone supplies enterprise role-based authorization, MFA, IdP lifecycle, production PKI, or approval policy. Those controls must be enforced by the trusted application/identity layer and independently tested. It also does not establish that the current orchestration database schema is production-ready.

## Review questions

Please challenge:
- Whether principal-to-tenant and principal-to-subject mapping is the right first supported deployment profile.
- Whether the helper function owner and privileges can be made least-privilege without opening an RLS bypass.
- How to test the model faithfully with PostgreSQL sessions and pools.
- Whether a signed-claim broker is preferable for the intended shared-pool deployment, and what database-side verification mechanism is defensible.
