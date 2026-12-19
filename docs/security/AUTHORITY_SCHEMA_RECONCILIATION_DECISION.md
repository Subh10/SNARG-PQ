# Authority Schema Reconciliation Decision

**Status:** canonical logical direction selected; production DDL and rollout remain unapproved.  
**Scope:** first shared-pool PostgreSQL SaaS identity profile.  
**Related:** `FIRST_DEPLOYMENT_IDENTITY_PROFILE.md`, `TENANT_MEMBERSHIP_AUTHORITY_SCHEMA_DESIGN.md`, PR #179.

## Decision

The canonical authority namespace for the first deployment profile is **`snarg_control`**.

The experimental `aegis_authority` migration 0015 is not the canonical schema and must not be promoted into production or treated as an alternate source of truth. It is retained as a historical, CI-tested schema experiment until a separately reviewed cleanup or replacement is approved.

The canonical authority owns tenant lifecycle, immutable principal mapping, memberships, role assignments, operation permissions, authorization decisions, and security audit metadata. It is separate from application tenant data and is accessed only through narrowly privileged control-plane, broker, and verifier paths.

## Canonical identity and identifier model

1. Human principals are keyed by the validated immutable OIDC pair `(issuer, subject)`. Email, display name, username, and IdP groups are attributes, not identity keys.
2. Service and worker principals use a separate immutable workload identity namespace (prefer SPIFFE-compatible IDs where available). They are not represented as humans.
3. Tenant IDs are opaque stable identifiers selected by the provisioning/control plane. The current `snarg_control` prototype's bounded text tenant key is retained for the logical first profile; do not silently cast it to UUID or infer it from a request.
4. Principal, membership, role, permission, and decision identifiers are internal opaque keys. The existing prototype's identity-generated bigint keys are acceptable for the logical first profile, subject to migration review; the public identity contract remains issuer+subject or workload identity, not an internal row number.
5. A principal may have multiple tenant memberships. Each membership is independently lifecycle-managed and uniquely scoped to its tenant/principal pair.

## Canonical authorization model

- Tenant lifecycle: active, suspended, disabled/closed. Disabled/closed tenants cannot authorize new work.
- Principal lifecycle: active, suspended, revoked/disabled. Suspended or revoked principals cannot authorize new work.
- Membership lifecycle: active, suspended, revoked, with not-before and optional expiry. Revocation is terminal unless a separately audited re-provisioning decision creates a new membership.
- Roles are SNARG-PQ-owned stable templates with an explicit catalogue version. Assignments are scoped to a tenant membership.
- Permissions are exact resource/action pairs (or their stable operation-scope equivalent), versioned with the product catalogue. No implicit wildcard grants.
- Multiple active roles union only their explicitly assigned permissions. No default tenant-admin role and no model-generated permission grants.
- Every authorization decision binds the validated principal, actor class (human/service/worker), tenant, exact operation, policy/catalogue version, outcome, and server-generated decision/correlation ID.
- Actor class in the verified transaction binding must match the authority principal's immutable class. A mismatch denies.
- Membership, principal, tenant, role assignment, permission catalogue, and role-permission changes must invalidate stale authorization. The initial profile requires an online check against current authority state in the protected transaction; any epoch/version fields supplement, not replace, that current-state check.

## Transaction identity and assertion format

The canonical assertion format is the already specified **SNARG-PQ tenant assertion v1 binary wire format**, with domain-separated Ed25519 signature input and shared Rust/PostgreSQL positive and negative vectors.

The JSONB-text assertion in the transaction-bound SQL PoC is disposable experimental encoding. It is not a second protocol and must not be used by a production broker. The broker, Rust code, PostgreSQL verifier, and authority decision path must consume the same deterministic v1 representation before integration.

The verified identity is bound to one backend and top-level transaction. Challenge consumption is atomic and one-time. No caller-settable GUC, request header, environment variable, tenant claim, or function parameter establishes identity.

## Schema mapping

The canonical logical namespace is `snarg_control`, based on the existing test-only schema prototype:

| Logical entity | Canonical object / requirement |
|---|---|
| Tenant | `snarg_control.tenants` |
| Principal | `snarg_control.principals`, with immutable principal type |
| Tenant membership | `snarg_control.memberships` |
| Role catalogue | `snarg_control.roles` |
| Permission catalogue | `snarg_control.permissions` |
| Tenant membership-role assignment | `snarg_control.membership_roles` |
| Role-permission assignment | `snarg_control.role_permissions` |
| Authority audit | `snarg_control.authority_audit`, append-only |
| Authorization decision | Must be explicitly persisted or durably correlated; include actor class, tenant, operation, policy/catalogue version, outcome, decision ID, and audit correlation |
| Revocation/version state | Must be added to the canonical schema and incremented transactionally for all access-affecting changes |

This is a logical mapping, not approval of the current prototype DDL. Before production migration, the schema must add and test: immutable principal identity/type; lifecycle transition constraints; terminal revocation semantics; tenant-aware foreign keys; membership/tenant/principal/policy versioning; append-only decision and audit evidence; external audit export; and narrowly scoped provisioning/broker/verifier grants.

The schema must be owned by dedicated NOLOGIN, NOSUPERUSER, NOBYPASSRLS roles. Broker runtime must not receive direct authority-table mutation rights or generic arbitrary-claims signing capability. Provisioning administration, broker decisions, verifier access, and application data access remain separate trust roles.

## Treatment of existing experimental artifacts

- `experiments/rustls-hybrid-tls13/tests/tenant_authority_schema_prototype.sql`: canonical logical prototype baseline, test-only. It is not production DDL.
- `experiments/rustls-hybrid-tls13/tests/tenant_authority_transaction_bridge.sql`: experimental bridge only; must be revised to enforce actor class and tested through the real verifier path.
- `experiments/rustls-hybrid-tls13/tests/tenant_authority_transaction_bridge_contract.sql`: bridge contract tests; fixture-inserted bindings do not constitute end-to-end verifier evidence.
- `experiments/rustls-hybrid-tls13/tests/transaction_bound_tenant_identity_poc.sql`: isolated verifier harness with disposable JSONB encoding; it must be aligned to binary assertion v1 before production integration.
- `migrations/postgresql/0015_tenant_membership_authority.sql`: noncanonical `aegis_authority` experiment; do not apply as the production authority migration. Do not mass-rename or mechanically transform it.

## Required follow-up gates

1. Update the canonical schema design and first-deployment profile to reference this decision.
2. Revise the `snarg_control` prototype and tests for immutable actor class, lifecycle, tenant-aware assignments, decision/audit records, and revocation versions.
3. Align the verifier harness to binary assertion v1 and shared cross-language vectors.
4. Add a single least-privilege end-to-end test: challenge → verified assertion → protected binding → current authority decision → tenant-scoped operation, all in one transaction.
5. Implement authenticated OIDC/workload adapters and the broker only after these contracts are stable.
6. Implement external signing-key custody, key lifecycle, audit export, provider support, and full legacy RLS conversion.
7. Obtain independent PostgreSQL/security review before production migration or merge.

## Explicit non-authorization

This decision selects a canonical logical direction only. It does not authorize production deployment, applying migration 0015, converting existing RLS paths, merging PR #179, changing `main`, or deploying infrastructure. PR #179 remains draft and unmerged.
