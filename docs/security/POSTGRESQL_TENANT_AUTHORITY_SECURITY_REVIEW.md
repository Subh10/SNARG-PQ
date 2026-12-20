# PostgreSQL Tenant Authority — Security Review

**Status:** isolated prototype review; not production approval.  
**Scope:** tenant authority schema, transaction-bound identity bridge, and immutable role-grant lifecycle prototype on `security/transaction-bound-tenant-identity-poc`.  
**Decision:** retain the prototype as a test artifact. Do not promote it to production DDL or grant additional runtime privileges until the findings below are closed.

## Review findings

### F-01 — Approval capability is not revalidated at grant activation
**Severity: High — closed in isolated prototype; production integration remains gated**

The prototype now treats approval authority as live, not as a permanent snapshot. `activate_role_grant` re-evaluates each recorded approver's effective `tenant.role_grants/approve` permission before counting that approval. It holds the tenant authority-state row `FOR SHARE` while checking capabilities; grant/revocation epoch updates take a conflicting row lock in the same transaction, preventing a capability revocation from racing past activation.

The adversarial contract records two approvals, revokes one approver's effective approval grant, and verifies activation is denied without appending an activation audit event. The PostgreSQL 16/pgsodium CI run `50667661928` completed successfully: all 19 substantive job steps passed, including the role-grant lifecycle contracts and two-principal tenant-isolation smoke.

**Closure boundary:** this closes the identified logic gap in the isolated prototype only. Production schema, privilege topology, deployment, and migration validation remain open.

### F-02 — Delegation lifecycle is not yet a complete controlled workflow
**Severity: High**

The prototype models append-only delegation and delegation-revocation records, and checks exact tenant, membership, and role matches. The inspected lifecycle SQL does not yet provide a complete narrowly scoped, verified-actor API for creating and revoking delegations. Delegation mutation also needs an explicit authorization-epoch/cache-invalidation contract.

**Required closure:** implement controlled delegation creation/revocation functions deriving actor and tenant from the transaction-bound identity; enforce who may delegate which role; lock delegation rows consistently; atomically audit changes; and test epoch behavior and concurrent grant activation versus delegation revocation. Keep direct table writes unavailable to application runtimes.

### F-03 — Caller-asserted identity authorization function must remain unreachable to runtimes
**Severity: High**

The base schema's `authorize_operation(issuer, subject, actor_type, tenant_id, ...)` accepts identity and tenant as arguments. The prototype revokes execution from `PUBLIC` and broker runtime, which is the correct fail-closed posture. It must not be exposed to application roles as an authentication boundary.

**Required closure:** only expose the transaction-bound identity API after verifying issuer, subject, actor type, and tenant are resolved from the verifier-owned binding inside the same transaction. Preserve spoofing, replay, pooler, and privilege regression tests.

### F-04 — Append-only triggers do not provide external tamper resistance or retention
**Severity: High**

The schema rejects row mutation and truncation for audit records. This protects against ordinary runtime DML, but does not by itself protect against privileged database owners/superusers, compromised backups, or administrative restore/rewrite. Retention, export, independent integrity verification, and access policy remain unspecified.

**Required closure:** define audit retention and privacy rules, export to independently controlled tamper-evident storage, integrity checkpoints, backup/restore validation, and fail-closed behavior when mandatory mutation audit cannot commit. Test the operational procedure, not only triggers.

### F-05 — Prototype fixtures and CI do not attest production privilege topology
**Severity: Medium**

The PostgreSQL CI workflow successfully applies isolated DDL and runs adversarial contracts, including runtime ACL checks, role-grant lifecycle tests, and two-principal PgBouncer isolation. Several fixture/bootstrap records are intentionally inserted by a privileged test connection. Passing these tests validates the prototype contract, not the live database role graph, managed-provider compatibility, production migration, or deployment configuration.

**Required closure:** produce a provider-specific deployment/role attestation, verify actual ownership and membership edges in a disposable production-like environment, and exercise migration upgrade/rollback plus backup/restore before any cutover.

### F-06 — Privileged-role classification and bootstrap policy remain incomplete
**Severity: Medium**

The lifecycle prototype defaults unclassified roles to privileged, which is conservative, but role classification governance, first-administrator bootstrap, recovery, and policy-change approvals are not yet a complete control-plane workflow.

**Required closure:** specify bootstrap and break-glass authority, dual-control requirements, role-classification change authority, immutable audit, recovery and rotation procedures. Keep unknown roles denied or subject to the stricter approval path.

## Verified strengths

- Runtime roles are explicitly denied direct access to grant requests, approvals, grant episodes, revocations, and delegation history in the lifecycle contract.
- The verifier owner is constrained to approval insertion and cannot directly mint or revoke grant episodes.
- Grant and revocation mutations use dedicated SECURITY DEFINER functions and a separate NOLOGIN mutator owner.
- The lifecycle contract covers two-person approvals, immutable grant episodes, duplicate activation, revocation rollback on audit failure, future/expired grants, legacy membership-role non-authority, and a concurrent activation/revocation harness.
- On commit `1fc1ed1f0897a18e924d3445a14f76e0b9827d2c`, all eight required CI workflows completed successfully, including the PostgreSQL 16/pgsodium verifier workflow and its adversarial contracts. The concurrency harness has passed one CI execution; repeatability/stress evidence is still required.

## Release gates

1. Close F-02 with controlled delegation lifecycle APIs and adversarial/concurrency tests; F-01 is closed in the isolated prototype only.
2. Define audit retention/export, bootstrap, break-glass, and recovery policy.
3. Verify role ownership, membership edges, grants, RLS, SECURITY DEFINER search paths, and provider compatibility against the actual deployment target.
4. Complete migration-upgrade/rollback and backup/restore exercises.
5. Complete independent security review and production integration review.
6. Only then propose a production migration and cutover plan.

**Conclusion:** the isolated prototype has meaningful defense-in-depth and green CI, but it is not production-ready. PR #179 remains draft and unmerged; `main` and live deployments are unchanged.
