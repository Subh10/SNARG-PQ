# Tenant Role Delegation and Approval Policy — Prototype Contract

**Status:** isolated design contract for PR #179. Not production authorization or deployment approval.

## Security objective

A tenant administrator must not be able to grant arbitrary roles merely because they hold a broad membership-administration permission. The control plane must prove (1) the actor's verified identity, (2) explicit delegation to the exact target role in the exact tenant, and (3) any required independent approvals for the exact grant request.

## Fail-closed defaults

- Every role is privileged by default. A role is lower-risk only when an explicit, reviewed classification says so.
- No wildcard role delegation exists. Delegation is an exact tenant + grantor membership + target role relationship.
- No delegation is inferred from role names, permission contents, or the existence of a tenant membership.
- The grantor must have an active, unexpired membership and an effective delegation record at decision time.
- The grantor cannot delegate a role they are not explicitly authorized to delegate.
- Service and worker principals cannot approve human privileged grants in this initial human-admin policy.
- The requester cannot approve their own request. Two approvals must resolve to two distinct immutable human principal IDs, each different from the requester.
- Approvals are single-use, expire, and bind to a canonical request digest covering tenant, target membership, role, validity window, requester, and policy version.
- Any change to the request creates a new request/digest; prior approvals cannot be reused.
- Re-grant after revocation creates a new grant episode. Expiry cannot be extended in place.
- Authority mutation, approval consumption, immutable grant/revocation facts, audit event, and tenant authorization epoch update must commit or roll back atomically.

## Required logical records

1. **Role classification:** role ID, classification (privileged or standard), policy version, changed-at, changed-by verified principal. Default is privileged; classification changes advance the global catalogue version and require audited control-plane mutation.
2. **Tenant role delegation:** tenant ID, grantor membership ID, exact grantable role ID, validity window, delegating verified principal, policy version, and immutable revocation event. A delegation is effective only while tenant, grantor principal, membership, and role remain active.
3. **Grant request:** immutable request ID and digest; tenant, target membership, role, validity window, requester principal, created-at, expiry, and request state. Request identity and scope cannot be edited after creation.
4. **Approval:** immutable request ID, approver principal ID, verified actor class, decision, timestamp, and correlation ID. Unique (request_id, approver_principal_id) prevents duplicate approval by one principal.
5. **Grant episode:** immutable grant ID, tenant, target membership, role, validity window, request ID, granting principal, and creation timestamp.
6. **Revocation event:** immutable event ID, grant ID, verified revoking principal, reason, effective timestamp, and correlation ID. Unique grant ID prevents a second successful revocation event.

These records are logical requirements; their final physical schema and indexes must be reviewed against the existing PostgreSQL version/provider matrix before implementation.

## Transaction and lock contract

All mutation paths use one documented order:
1. Active tenant row.
2. Actor principal and target membership rows in deterministic identifier order.
3. Target role and request/approval rows in deterministic identifier order.
4. Tenant authorization epoch and global catalogue version rows.
5. Evaluate delegation, role classification, request digest, approval distinctness, expiry, and current authority.
6. Append immutable grant/revocation facts and mandatory audit record; consume approval state and advance the tenant epoch in the same transaction.

Bound lock waits and retries. A timeout, serialization failure, missing audit capability, or unavailable verifier binding must fail closed.

## Adversarial acceptance matrix

- Undelegated role grant is denied even to a tenant administrator.
- Delegation for tenant A cannot be reused in tenant B.
- Delegation for role X cannot authorize role Y.
- Expired/revoked delegation, suspended/revoked membership, inactive role, or inactive tenant denies.
- Omitted role classification is privileged, never standard.
- Requester self-approval is denied.
- Two approval rows for one principal do not satisfy dual control.
- Two distinct non-requester human principals are required for privileged grants.
- Service/worker approvals are rejected by this policy.
- Approval for a modified request digest is rejected.
- Expired or already-consumed approvals are rejected.
- Concurrent duplicate grant requests cannot create duplicate effective grants.
- Concurrent revocations create at most one revocation event.
- Grant racing membership suspension/revocation serializes under the shared lock order.
- Role/permission retirement racing grant creation cannot leave an effective grant.
- Audit insertion failure rolls back grant/revoke, approval consumption, and epoch changes.
- Broker/provisioning runtime cannot read or directly mutate delegation, request, approval, grant, or revocation records.
- Caller-supplied actor strings never establish requester, approver, grantor, or revoker identity.

## Implementation boundary

Do not implement SECURITY DEFINER grant/revoke functions until the physical schema, role-classification policy, delegation lifecycle, request digest encoding, and approval lifecycle are represented in executable PostgreSQL tests. Do not switch authorization away from the legacy compatibility fixture until grant episodes and revocation events are complete and tested. This contract does not approve production DDL, broker integration, key custody, or release.
