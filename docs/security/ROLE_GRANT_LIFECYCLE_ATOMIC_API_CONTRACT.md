# Role Grant Lifecycle — Atomic Mutation API Contract

Status: prototype design gate; no production migration or rollout approval.
Scope: `experiments/rustls-hybrid-tls13/tests/tenant_role_grant_lifecycle_prototype.sql` and its disposable PostgreSQL contract.

## Why the direct-table prototype is not sufficient

The current prototype proves that grant episodes, approvals, and revocations are append-only; that two distinct approvals are required by the episode trigger; that effective authorization reads grant episodes rather than legacy `membership_roles`; and that grant/revocation triggers advance the tenant authorization epoch.

It does **not** yet provide a complete supported mutation API for grant activation and revocation. Runtime roles must therefore remain unable to insert grant episodes or revocations directly. Do not treat the current direct inserts in the disposable contract as a production interface.

## Required API boundary

Implement two narrowly scoped `SECURITY DEFINER` functions in the disposable prototype first:

- `activate_role_grant(request_id, request_digest, correlation_id)`
- `revoke_role_grant(grant_episode_id, reason_code, correlation_id)`

Neither function accepts an actor principal, issuer, subject, tenant ID, membership ID, or role ID as authoritative input. Both derive the actor and tenant exclusively from the verifier-owned transaction binding for the current backend PID and top-level transaction ID. Caller-supplied IDs identify the target record only; the function must verify that target is in the verified tenant scope.

Both functions must use a fixed safe `search_path`, dedicated NOLOGIN/NOSUPERUSER/NOBYPASSRLS owner, explicit execute grants, and no direct table/sequence privileges for runtime roles.

## Activation transaction

Within one PostgreSQL transaction, the function must:

1. Require a live verified human transaction binding.
2. Lock the immutable grant request row with `FOR UPDATE`; verify digest, tenant, membership, role, not-before, and expiry.
3. Derive the verified actor's active tenant membership and require the current activation permission through the transaction-bound authorization path.
4. Revalidate at least two distinct approvals for the exact request digest. Each approver must still be an active human principal and active tenant member; each approval must be unexpired; requester/approver separation must hold; the exact role delegation must still be active and unrevoked. Approval provenance must not be caller-supplied.
5. Lock the relevant approval and delegation rows so concurrent revocation cannot race activation. Lock order must be documented and consistent across approval, delegation revocation, activation, and tenant/principal lifecycle changes.
6. Insert exactly one immutable grant episode. The unique request constraint must make duplicate activation fail closed.
7. Append one immutable `authority_audit` event containing the verified issuer/subject, tenant, grant episode/request identifiers, role, decision `change`, reason, and correlation ID. Never put secrets or assertion bytes in audit details.
8. Rely on the grant trigger to advance the tenant authorization epoch in the same transaction; verify the epoch row exists and the increment is committed with the episode and audit event.

Any failure must abort the whole transaction: no episode without audit, no audit claiming activation without an episode, and no epoch increment without both records.

## Revocation transaction

Within one PostgreSQL transaction, the function must:

1. Require a live verified human transaction binding and derive tenant/actor from it.
2. Lock the target grant episode `FOR UPDATE`; verify it belongs to the verified tenant and is not already revoked.
3. Require the current revocation permission using the transaction-bound authorization path. Emergency revocation may use a separately named, explicitly reviewed permission; it must not be an implicit bypass.
4. Insert exactly one immutable revocation row. The unique grant-episode constraint must make duplicate or concurrent revocation fail closed.
5. Append one immutable `authority_audit` event with verified actor, tenant, target episode, reason, and correlation ID.
6. Rely on the revocation trigger to advance the tenant authorization epoch in the same transaction.

Any failure must roll back the revocation, audit, and epoch change together.

## Concurrency and rollback acceptance tests

The disposable PostgreSQL suite must prove:

- Two concurrent activations of one request cannot create two episodes.
- Two concurrent revocations of one episode cannot create two revocation records or two successful audit events.
- Activation racing with revocation of an approval or delegation cannot use stale authority.
- Revocation racing with a protected operation is serialized by the existing tenant/catalogue epoch protocol; stale authorization decisions fail closed.
- An injected audit insert failure rolls back the episode/revocation and epoch change.
- An injected epoch-update failure rolls back the episode/revocation and audit event.
- A wrong-tenant target, wrong digest, missing binding, service/worker actor, inactive membership, expired approval, revoked delegation, requester self-approval, or insufficient approvals is denied.
- Direct INSERT/UPDATE/DELETE/TRUNCATE on request, approval, episode, revocation, delegation, and audit tables is denied to all runtime roles.
- The broker runtime can execute only the intended API functions and cannot choose or forge actor identity.
- Tests run under actual least-privilege login roles, not only an owner session with simulated `SET ROLE`.

## Gate before implementation is considered complete

Do not mark the lifecycle milestone complete until the functions, privilege contract, adversarial SQL tests, and PgBouncer two-principal smoke all pass on the same exact commit. This remains an isolated experiment until a separate production migration review and independent PostgreSQL security review are complete.
