# Gate A — Actor Attribution and Verifier Evidence Contract

Status: proposed documentation-only reconciliation. This document authorizes no production DDL, runtime grant, deployment, release, or merge.

Parent: PR #262, stacked on the transaction-bound verifier design and Gate A decision record.

## 1. Purpose and canonical-schema observations

This contract closes two design gaps before protected identity DDL is proposed: (a) how a system-originated audit event obtains trustworthy actor attribution, and (b) what immutable evidence ties an authorization decision to the exact verifier operation.

The canonical migration currently defines:

- `authorization_decisions` with a database-generated `decision_id`, tenant/principal/membership references, actor type limited to `human`, `service`, or `worker`, resource/action, allow/deny result, reason, authorization epoch, catalogue version, correlation ID, and decision timestamp;
- `authority_audit` with nullable tenant, required non-empty `actor_issuer` and `actor_subject`, actor type including `system`, event/target/decision/reason, correlation ID, timestamp, and JSON details;
- an AFTER INSERT trigger that writes the corresponding outbox record in the same transaction.

The current decision table has no transaction ID or verifier-evidence columns. The audit schema's `system` actor type does not itself define a trustworthy system identity. These are design gaps, not permission to write caller-asserted values into the existing tables.

## 2. Actor attribution contract

### 2.1 Trusted human, service, and worker actors

For tenant-scoped authorization decisions, the actor must resolve to an immutable canonical principal using the verified identity binding. The authority function derives issuer, subject, principal type, and actor class from protected verifier state and canonical principal records; it must not trust separate caller-supplied actor fields.

A service or worker performing a tenant-scoped operation remains subject to the same tenant membership, role, permission, epoch, scope, and lock-order checks as any other principal. The `system` audit label is not a bypass role and must never imply authorization.

### 2.2 System-originated control-plane audit events

Use `actor_type = 'system'` only for genuinely global control-plane lifecycle events that do not represent a tenant principal exercising a tenant permission—for example, a platform key-lifecycle event.

The reserved system identity must be resolved by a protected, database-controlled registry or equivalent immutable deployment-owned mapping. The caller may supply only an opaque, non-authoritative actor handle; the protected function resolves the exact issuer and subject. Do not accept arbitrary issuer/subject strings, custom GUCs, request headers, or session metadata as proof of system identity.

The registry/mapping must be provisioned through a reviewed privileged control-plane process, protected from runtime mutation, and versioned for audit. A stable namespace such as `urn:snarg-pq:system` may be used for the issuer, with a fixed registered subject per approved component. The actual subject values must come from the approved deployment registry—not be invented by an API caller or silently hard-coded into an unreviewed migration.

For global lifecycle events, `tenant_id` may be NULL as permitted by the canonical audit schema. For tenant-scoped actions, use the actual verified service/worker principal and tenant context; do not relabel them as global system events.

### 2.3 Decision-table compatibility

The canonical `authorization_decisions.actor_type` constraint does not include `system`. Do not widen it merely to make the audit table and decision table look symmetrical. A global system lifecycle event is an audit event, not a tenant authorization decision. If a future requirement needs system-originated tenant authorization, model it as an explicitly provisioned service principal and subject it to normal authorization checks.

## 3. Immutable verifier evidence contract

Every authorization decision produced from a verified assertion must be traceable to the exact transaction and verifier inputs without storing private key material or routinely retaining the full signed assertion.

The proposed evidence record should include, at minimum:

1. **Database transaction identity:** top-level PostgreSQL `xid8` obtained inside the protected transaction using `pg_current_xact_id()`. It is not the decision ID, correlation ID, backend PID, or a caller-supplied value.
2. **Assertion format:** explicit protocol/version identifier (Tenant Assertion v1) and signature algorithm identifier.
3. **Trust-anchor identity:** immutable trust-anchor record/version identifier plus issuer, key ID, and audience as resolved from the protected registry.
4. **Signed decision identity:** the signed assertion's decision identifier, distinct from the database-generated `decision_id`.
5. **Exact-byte digest:** SHA-256 over a versioned, domain-separated representation of the exact signed envelope bytes, including the exact payload bytes and detached signature. Define the byte framing unambiguously in the protocol before implementation; never parse and reserialize claims before hashing.
6. **Verification outcome:** a constrained verifier result and reason code. A successful evidence record must mean cryptographic verification and challenge/transaction binding both succeeded; a mere provider return value is insufficient.
7. **Decision context:** canonical tenant authorization epoch, catalogue version, exact scope identifier/version, and canonical resource/action mapping used by the authority function.

Evidence fields are database/verifier-derived. They must not be writable by ordinary runtime roles, mutable after insertion, or accepted as independent caller parameters. The decision and its evidence must be committed atomically with the authorization decision and corresponding audit/outbox event.

### 3.1 Storage and retention

Prefer typed, constrained columns or a dedicated immutable evidence relation with a one-to-one foreign key to the canonical decision. Do not rely on unvalidated JSON as the only authoritative representation for transaction ID, digest, trust-anchor version, or verification outcome.

Do not store private keys, bearer credentials, or full signed assertions by default. Retain only the exact-byte digest and the minimal metadata needed to reproduce the trust and decision chain. Any exceptional full-assertion retention requires a separate data-classification, access, and retention review.

For historical rows created before verifier evidence exists, use an explicit `legacy_unverified` evidence state (or equivalent) with NULL evidence fields where permitted. Never fabricate transaction IDs, digests, key versions, or successful verification claims for legacy decisions.

## 4. Atomic outcome semantics

The implementation must distinguish an expected authorization denial from an infrastructure or integrity failure.

### Expected denial

- The verifier may successfully establish the caller's identity while the authority function determines that the principal, membership, epoch, permission, or scope does not authorize the requested operation.
- The transaction may commit a denial decision and its audit/outbox evidence.
- The protected business mutation must not occur.
- The denial reason must be constrained and must not expose sensitive verifier internals.

### Infrastructure or integrity failure

Any verifier/provider failure, malformed or mismatched assertion, challenge replay, transaction/backend mismatch, trust-anchor lookup/lock failure, database error, audit insert failure, outbox trigger failure, or protected-operation failure must abort the complete transaction.

No partial authorization decision, consumed challenge, verified binding, audit event, outbox row, or protected business mutation may survive a failed transaction. Do not convert infrastructure failures into ordinary authorization denials merely to keep a request flowing.

The outbox remains transactionally coupled to the audit insert through the canonical trigger. A successful response must not be returned before the top-level transaction commits.

## 5. Lock-order and lifecycle implications

This contract does not replace the proposed identity-before-authority lock order in PR #262. The eventual implementation must:

- lock the trust-anchor version before verification so emergency revocation and verification have a defined serialization point;
- lock and consume the challenge exactly once;
- create/consume the transaction binding only within the same live top-level transaction;
- acquire the complete canonical authority lock set before the first authority mutation;
- insert the decision, evidence, audit, and outbox effects atomically;
- keep global system-actor registry reads/updates within a reviewed lock protocol, without acquiring an identity lock after an authority lock.

A global system actor registry is a proposed design dependency, not an existing canonical object. Its ownership, provisioning, immutability, lock class, and interaction with key-lifecycle revocation must be settled before executable DDL is authored.

## 6. Required acceptance tests before Gate A closure

1. A caller cannot forge system issuer/subject through SQL arguments, headers, GUCs, pool metadata, or runtime table access.
2. Only a registered system actor handle resolves to the immutable issuer/subject; unknown, disabled, or stale handles fail closed.
3. Tenant-scoped service/worker decisions resolve to canonical principals and cannot use the global system identity to bypass membership or permission checks.
4. Global system lifecycle audit events use the reserved system identity and do not create a tenant authorization decision.
5. The database transaction ID is obtained from the live top-level transaction and matches the protected transaction; caller-provided IDs are ignored or rejected.
6. Digest test vectors prove exact-byte framing, domain separation, signature inclusion, and rejection of altered payload/signature bytes.
7. Trust-anchor record/version, assertion version, key ID, issuer, audience, scope version, epoch, and catalogue version are bound to immutable decision evidence.
8. Evidence, decision, audit, outbox, challenge consumption, binding, and protected mutation commit or roll back as one unit.
9. Expected denial commits only the denial decision/audit/outbox and performs no protected mutation.
10. Provider, database, audit, outbox, cancellation, timeout, and protected-operation failures leave no partial effects.
11. Legacy decisions are represented as `legacy_unverified`; no evidence is fabricated.
12. All applicable concurrency and rollback schedules pass on PostgreSQL 16 and 17 under distinct least-privilege roles.

## 7. Explicit non-goals

This document adds no SQL, migration, table, function, verifier, broker, OIDC flow, KMS/HSM integration, runtime grant, deployment, release, or production capability. It does not approve the proposed actor registry or evidence schema for implementation. It does not close Gate A or authorize any merge.

Gate A remains open until the actor identity source, evidence schema, exact digest framing, transaction semantics, and full lock graph are reviewed together and backed by adversarial PostgreSQL 16/17 tests.
