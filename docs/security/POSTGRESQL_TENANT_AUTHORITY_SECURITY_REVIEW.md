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

### F-02 — Delegation lifecycle is not yet a production-integrated workflow
**Severity: High — closed in isolated prototype; production integration remains gated**

The prototype now exposes narrowly scoped SECURITY DEFINER APIs, create_role_delegation and revoke_role_delegation, owned by the dedicated NOLOGIN mutator role. Both derive actor and tenant from the transaction-bound verified identity. Creation requires an active human tenant member with effective tenant.role_grants/delegate authority and an existing effective grant for the exact standard-classified role; unknown/unclassified roles fail closed. Revocation is tenant-scoped, requires the delegator or an actor with effective revoke authority, and locks the tenant authority state before the delegation row.

Both mutations append immutable history and actor-attributed audit records in the same transaction. The tenant authorization epoch advances transactionally, invalidating stale authorization state. The adversarial lifecycle contract verifies unbound and unauthorized creation denial, exact-role constraints, audit attribution, epoch advancement, duplicate-revocation denial, and rollback of revocation plus epoch when audit insertion fails.

The Python end-to-end harness now races independent PostgreSQL sessions for grant activation against delegation revocation. The shared tenant-authority lock serializes the operations; the test accepts only the serializable outcomes (activation commits before revocation, or activation is denied after revocation), and verifies persisted grant/audit state and exact epoch increments. On commit 4ee7a368c45809493c36ec4c7901cb1210af7ada, all eight required PR workflows passed, including PostgreSQL 16/pgsodium; the PostgreSQL job completed all substantive steps, including the adversarial lifecycle contracts and two-principal/PgBouncer smoke.

**Closure boundary:** F-02 is closed in the isolated prototype only. This is one successful CI execution, not repeated stress evidence or production integration.

### F-03 — Caller-asserted identity authorization function must remain unreachable to runtimes
**Severity: High — closed in isolated prototype; production integration remains gated**

The base schema's `authorize_operation(issuer, subject, actor_type, tenant_id, ...)` accepts caller-asserted identity and tenant arguments. The prototype now revokes EXECUTE from `PUBLIC`, `snarg_broker_runtime`, `snarg_provisioning_runtime`, `snarg_runtime_a`, and `snarg_runtime_b`. The transaction-bound `authorize_current_operation` path derives actor and tenant from the verifier-owned binding matching the current backend PID and transaction ID; its SECURITY DEFINER boundary uses a fixed search path.

The contract verifies that the base caller-asserted function is not executable by PUBLIC or runtime roles and that none of the four runtime roles inherits any of the internal authority-owner roles (`snarg_membership_provisioner_owner`, `snarg_role_grant_mutator_owner`, `snarg_identity_verifier_owner`, or `snarg_control_owner`). Existing transaction-bridge contracts retain stale-binding, cross-tenant, and direct-write denial checks. On commit `da9db88c47f84177c245938c694426cdc435d4f3`, all nine associated workflow runs completed successfully, including PostgreSQL 16/pgsodium, core CI, Rustls, API fuzz smoke, OpenSSL ML-KEM interoperability, Marketplace Action, feature isolation, and released-action install smoke.

**Closure boundary:** F-03 is closed in the isolated prototype only. This does not establish production identity-broker integration, deployment role topology, or production readiness.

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
- The lifecycle contract covers two-person approvals, immutable grant episodes, duplicate activation, revocation rollback on audit failure, future/expired grants, legacy membership-role non-authority, controlled delegation creation/revocation, and audit-failure rollback.
- The Python end-to-end harness covers concurrent grant activation/revocation and activation racing delegation revocation using independent verified sessions. On commit 4ee7a368c45809493c36ec4c7901cb1210af7ada, all eight required PR workflows passed; the PostgreSQL 16/pgsodium job completed all substantive checks. Repeatability/stress evidence and production integration remain open.
- The base caller-asserted authorization function is not executable by PUBLIC or runtime roles, and runtime roles cannot inherit the internal authority-owner roles. On commit da9db88c47f84177c245938c694426cdc435d4f3, all nine associated workflow runs completed successfully.

## Release gates

1. F-01, F-02, and F-03 are closed in the isolated prototype only; retain repeatability/stress testing and production integration as release gates.
2. Define audit retention/export, bootstrap, break-glass, and recovery policy.
3. Verify role ownership, membership edges, grants, RLS, SECURITY DEFINER search paths, and provider compatibility against the actual deployment target.
4. Complete migration-upgrade/rollback and backup/restore exercises.
5. Complete independent security review and production integration review.
6. Only then propose a production migration and cutover plan.

**Conclusion:** the isolated prototype has meaningful defense-in-depth and green CI, but it is not production-ready. PR #179 remains draft and unmerged; `main` and live deployments are unchanged.
