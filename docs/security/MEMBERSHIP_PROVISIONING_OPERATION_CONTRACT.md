# Membership Provisioning Operation Contract

**Status:** implementation contract for review; design artifact only, not production SQL.
**Scope:** the first shared-pool SaaS profile using the canonical `snarg_control` authority model.
**Tracking:** prototype PR #179; this contract does not authorize a production migration or merge.

## 1. Security boundary

Membership provisioning is an administrative authority operation, not a broker-runtime capability.

- The broker may submit a request to the provisioning service, but it must not write `snarg_control.memberships` or `snarg_control.authority_audit` directly.
- The provisioning service must derive the acting administrator from a verified, transaction-bound identity. Caller-supplied issuer, subject, actor class, tenant, or administrator identifiers are not proof of authority.
- The service must resolve that immutable principal against current `snarg_control` state and require an explicit, active administrative permission for the exact operation `tenant.memberships.provision`.
- The actor class must match the immutable principal class. A service or worker identity must not be treated as a human administrator merely because the request labels it as one.
- The target principal must already exist as an authenticated/validated authority principal, or be created through a separately reviewed principal-linking operation. Provisioning must not silently trust arbitrary identity claims.

## 2. Narrow operation contract

The initial operation is intentionally limited to creating one active membership episode for one existing principal in one active tenant.

Inputs are limited to:
- A tenant key and target principal reference resolved against authoritative database rows.
- A server-generated correlation/request identifier.
- An allowlisted reason code and bounded, non-secret metadata.
- The verified transaction context used to identify the administrator.

The operation must not accept caller-selected membership IDs, actor identity fields, role grants, authorization epochs, audit timestamps, or audit event IDs. A new membership receives no roles by default; role assignment is a separate privileged operation with its own audit event.

## 3. Atomic transaction requirements

The following steps must succeed or fail as one PostgreSQL transaction:

1. Resolve the verified actor and lock/read the current authority state needed to validate the actor's active status and exact provisioning permission.
2. Lock the target tenant and target principal authority rows in a consistent documented order; require both to be active.
3. Check for an existing active or suspended membership episode. If one exists, deny without mutation. A suspended episode must not be bypassed by creating a second active episode.
4. Insert a new active membership row. A revoked historical row remains immutable; re-provisioning creates a new membership ID and never reactivates the old row.
5. Append exactly one actor-attributed `membership.provisioned` event to `snarg_control.authority_audit`, identifying the tenant, target membership, actor issuer/subject, reason code, and correlation ID. Metadata must be allowlisted and contain no credentials or tokens.
6. Ensure the tenant authorization epoch is advanced by the existing membership-change trigger in the same transaction. Record the resulting epoch in the audit event where the final schema supports it; do not accept an epoch supplied by the caller.
7. Return only the newly created membership identifier and a non-sensitive result. Any validation, membership insert, audit insert, or epoch update failure must roll back all writes.

The operation must be idempotent with respect to a caller-supplied request/idempotency key only if the key is persisted and uniqueness is enforced transactionally. A retry must never create duplicate active membership episodes or duplicate successful audit events.

## 4. Database privilege model

The production design must introduce a dedicated non-login, non-superuser, non-bypass-RLS provisioning owner/execution role, distinct from:
- `snarg_broker_runtime`;
- `snarg_identity_verifier_owner`;
- `snarg_control_owner`;
- application data-access roles.

The provisioning path must use a fixed, reviewed `search_path`, fully qualified object references where practical, and narrowly scoped EXECUTE/table/sequence privileges. It must not grant the broker direct INSERT/UPDATE/DELETE/TRUNCATE privileges on memberships or audit. Public execution must be revoked. No role membership or inherited privilege may let the broker assume the provisioning role.

The final role/grant design must be validated against the actual PostgreSQL provider and live database ACLs. A SECURITY DEFINER function is not automatically safe: its owner, callable surface, argument validation, search path, object ownership, and all transitive functions must be reviewed.

## 5. Required adversarial tests

The disposable PostgreSQL contract suite must prove:

- Broker runtime cannot directly insert, update, delete, or truncate membership or authority-audit rows, and cannot execute the provisioning operation.
- An unverified caller, inactive actor, wrong actor class, non-administrator, inactive tenant, or inactive target principal is denied without any membership or audit mutation.
- A suspended membership blocks creation of a second live episode.
- A revoked membership is never reactivated; a separately authorized re-provisioning creates one new active episode and preserves the revoked row.
- Successful provisioning creates exactly one membership and exactly one matching actor-attributed audit event.
- Audit insertion failure rolls back membership insertion and the authorization-epoch change.
- Concurrent duplicate requests serialize or fail safely; the partial unique index remains the final invariant.
- No role is granted implicitly.
- The audit event cannot be updated, deleted, or truncated by broker or provisioning runtime roles.
- Transaction rollback leaves no membership, audit, or idempotency residue.

Tests must exercise the actual verified-identity-to-provisioning path. Direct fixture inserts may prepare test state but must not be represented as evidence that production provisioning is implemented.

## 6. Explicit non-goals and release gates

This contract does not implement an HTTP provisioning API, OIDC login, administrator UI, invitation/SCIM workflow, role assignment, production broker, key custody, or provider compatibility. Those require separate reviewed work.

Before production use:
- Reconcile the final schema and audit fields with the canonical `snarg_control` model.
- Implement the narrowly privileged operation and end-to-end adversarial tests.
- Validate ownership, grants, default privileges, RLS, `search_path`, and role inheritance against a live database.
- Complete independent PostgreSQL security review and provider-specific pgsodium/key-custody decisions.

Until those gates pass, PR #179 remains an experimental prototype and is not production-ready.
