# SNARG-PQ PostgreSQL Tenant Identity Boundary (M1)

**Status:** Trusted session-identity migration and adversarial CI contract committed on PR #120; CI validation, pool integration, and deployment validation pending  
**Scope:** Experimental PostgreSQL agent-authority schema  
**Applies to:** PostgreSQL 14+  
**Security posture:** This document is a design decision, not evidence of production readiness.

## Problem

The current tenant row-level-security migration scopes rows using a caller-set PostgreSQL custom configuration setting. A database session can change that setting, including when it uses transaction-local configuration. A role that can execute arbitrary SQL can therefore set a different tenant value. Transaction-local use prevents context leakage when correctly managed, but does not authenticate the value.

The existing setting is context propagation, not a tenant identity boundary. Do not describe the current GUC-only policy as protection against a compromised shared runtime database credential or arbitrary SQL execution under that credential.

## Decision

Use a distinct PostgreSQL LOGIN identity for each tenant database security context. RLS derives the tenant from PostgreSQL's authenticated `session_user`, not from `current_user` or an application-set GUC.

A tenant login may be granted membership in a common least-privilege `NOLOGIN` runtime role and use `SET ROLE` for shared object privileges. The RLS identity remains `session_user`, which is the original authenticated connection role and is not changed by `SET ROLE`. Do not grant tenant logins membership in other tenant login roles, and do not grant superuser, role-creation, database-creation, replication, or `BYPASSRLS` privileges.

A protected mapping associates each tenant login role with exactly one tenant ID. RLS obtains the tenant through a narrowly scoped lookup function owned by a dedicated `NOLOGIN` non-superuser owner role. The function must:
- use `SECURITY DEFINER` only where required to read the protected mapping;
- pin `search_path` to trusted schemas (or fully qualify every object);
- read `session_user`, never caller-controlled text or `current_user`;
- return no tenant for an unmapped login and thereby fail closed;
- have PUBLIC execution revoked and execution granted only to the shared `NOLOGIN` runtime role;
- have no dynamic SQL and expose no mapping-write operation.

The mapping table is writable only by a deployment/security-administration identity. Runtime roles receive no direct SELECT or DML privileges on it. The function owner must not be a superuser, table owner of tenant data, or a role available to application logins.

## Connection-pool requirements

- Authenticate connections with the tenant-specific LOGIN role.
- Pool and reuse connections only within the same authenticated tenant identity. A pool key must include the database identity/tenant security context.
- A shared application login serving multiple tenants is not acceptable for this model.
- `SET ROLE` to the common runtime role is allowed only if the original `session_user` remains tenant-specific and the role graph does not permit cross-tenant role assumption.
- On checkout, assert the expected `session_user` and fail closed on mismatch. Do not attempt to switch tenant identity by setting a GUC.
- Provision and revoke tenant database identities through a controlled administrative workflow; rotation/revocation must drain or terminate existing pooled sessions as appropriate.

## Threat model and limits

This protects tenant row scoping against caller-controlled GUC changes and SQL execution under a tenant-specific, non-privileged database login, assuming PostgreSQL authentication and role administration remain trusted.

It does not protect against PostgreSQL superusers, database administrators who can alter the mapping/function/policies, compromise of the tenant's database credential, or an application deliberately routing one tenant's request through another tenant's authenticated connection. Those require separate administrative controls, credential isolation, application authorization, monitoring, and incident response.

If operational constraints require a single shared database login, this design cannot claim database-enforced tenant identity against arbitrary SQL under that login. A separately authenticated trusted database gateway or a properly verified asymmetric assertion boundary would then be required; a plain custom GUC or caller-accessible signing oracle is not an acceptable substitute.

## Required implementation and acceptance tests

1. [x] Add a protected role-to-tenant mapping and a fail-closed `session_user` lookup function with hardened ownership, privileges, and search path (migration `0011`; exact-head CI still pending).
2. [x] Replace GUC-only policies for all tenant-owned tables in a versioned migration; ensure `USING` and `WITH CHECK` use the same identity function (migration `0011`; exact-head CI still pending).
3. [ ] Verify unmapped logins see zero rows and cannot insert/update rows for any tenant (adversarial test added; execution pending).
4. [ ] Verify tenant A cannot read, update, delete, or insert tenant B rows, including by changing `snarg.tenant_id` and other custom GUCs (adversarial test added; execution pending).
5. [ ] Verify `SET ROLE` to the common runtime role does not change the resolved tenant; verify tenant A cannot `SET ROLE` to tenant B's login (adversarial test added; execution pending).
6. Verify a shared/unmapped login fails closed, and table owners, migration roles, and superusers are excluded from runtime tests rather than mistaken for protected runtime identities.
7. Verify connection-pool reuse cannot carry tenant A's authenticated identity into tenant B's request; test separate tenant pools and revocation/drain behavior.
8. Verify runtime roles cannot read or modify the mapping table, replace the lookup function, alter policies, or assume privileged roles.
9. Run the full migration chain and all existing PostgreSQL contract tests on PostgreSQL 14 and 16 before considering the migration accepted.

## Rollout and compatibility

This is a breaking deployment-contract change: current CI connects as one shared database login and the existing smoke test changes to a `NOLOGIN` role while relying on a caller-set tenant context. The test harness must be changed to create tenant-specific LOGIN roles, connect as each tenant identity, and separately exercise the common runtime role. Do not silently preserve a GUC fallback in production policies.

The schema remains experimental until migration implementation, PostgreSQL contract tests, connection-pool integration tests, operational provisioning/rotation procedures, and independent security review are complete.
