# Persistent Agent Registry and Server-Side Authorization — Implementation Contract

**Status:** Implementation contract for the next engineering milestone. Not deployed persistence or production authorization.  
**Reference branch:** `experiment/rustls-hybrid-tls13-harness`  
**Database direction:** PostgreSQL reference implementation first; MySQL/InnoDB must satisfy the same observable contract.

## 1. Scope and non-goals

This contract turns the in-memory test-only registry into a persistent, server-enforced identity and authorization service. It is intended to support both enterprise IT/identity governance and sovereign defensive security operations.

In scope:
- Persistent tenant-scoped agent identities and lifecycle.
- Immutable, versioned tool grants and resource constraints.
- Authenticated actor context supplied by a trusted authentication boundary.
- Server-side authorization on every tool invocation.
- Revocation, suspension, expiry, and audit events.
- PostgreSQL-first implementation and MySQL conformance.

Out of scope for this milestone:
- Production PKI, certificate issuance, secrets manager, or credential minting.
- Model gateway/provider integration.
- Autonomous security response.
- Classified data handling, accreditation, certification, or procurement qualification.
- Treating model output, prompt content, or caller-supplied tenant IDs as trusted identity.

## 2. Trust boundary and request contract

The authorization service accepts a trusted `AuthenticatedActor` produced by a separately validated authentication middleware. The actor contains:
- `tenant_id`
- `subject_id`
- `principal_type` (human, agent, service)
- `environment`
- authentication strength/context reference
- credential/session identifier or immutable authentication event reference

The tool request contains:
- `agent_id`
- `tool_id`
- immutable `schema_version`
- `operation_id`
- `side_effect_class`
- `resource_id`
- canonical action/request digest
- request/correlation identifier

**Never derive trusted tenant, principal, environment, role, or approval status from model-generated JSON or an untrusted request body.** The service resolves the agent record by the authenticated tenant and agent identifier, and checks the authenticated actor is permitted to invoke on behalf of that agent. A model cannot choose its own identity or tenant.

## 3. Logical data model

### `agents`

| Column | Contract |
|---|---|
| tenant_id | Non-null tenant key; part of every tenant-scoped unique/FK |
| agent_id | Opaque immutable identifier; globally unique or unique with tenant |
| display_name | Bounded human-readable name |
| purpose | Declared business/security purpose |
| owner_subject_id | Accountable human/team subject |
| agent_type | Governed category and execution class |
| environment | Exact deployment environment |
| status | pending, active, suspended, revoked |
| model_policy_id | Reference to approved model policy; not a permission grant |
| config_version | Monotonically increasing version |
| created_at, updated_at | Database timestamps |
| expires_at | Optional mandatory lifecycle expiry by policy |
| row_version | Optimistic concurrency/fencing value |

Required invariants:
- Immutable identity key and tenant ownership.
- No agent self-registration, owner change, status change, or grant mutation.
- Tenant-aware foreign keys and queries.
- Revoked identity cannot be reactivated; re-registration creates a new identity.
- Suspended/revoked/expired agents cannot execute tools.

### `tool_grants`

| Column | Contract |
|---|---|
| tenant_id, agent_id | Composite reference to agent |
| grant_id | Opaque immutable grant identifier |
| tool_id | Exact connector/tool identifier |
| schema_version | Exact immutable schema version |
| operation_id | Exact operation |
| side_effect_class | read, write, consequential |
| resource_scope | Canonical typed resource selector |
| constraints | Validated structured policy constraints; not executable SQL |
| not_before, expires_at | Bounded validity interval |
| approval_policy_id | Optional independent approval policy reference |
| rate/budget limits | Explicit bounded limits |
| grant_version | Immutable version |
| revoked_at | Revocation timestamp, if revoked |
| created_by, created_at | Authenticated administrator and timestamp |

Grant changes create a new version or grant record; they do not rewrite historical authorization evidence. Resource matching must be performed by typed resource evaluators, not substring/prefix matching.

### `agent_audit_events`

Append-only events for registration, activation, suspension, revocation, owner/config changes, grant creation/revocation, authorization allow/deny, and administrative review. Store actor, tenant, agent, event type, timestamp, correlation ID, policy/grant version, decision reason code, and integrity metadata. Do not store secrets or unrestricted prompts.

Database permissions and application code must prevent ordinary service roles from updating/deleting audit history. Tamper-evidence and external retention/backup controls require a separate design.

## 4. PostgreSQL reference schema principles

- Use explicit tenant-scoped unique constraints and composite foreign keys.
- Use database-enforced uniqueness for agent identity and grant identity.
- Use transactions for every state mutation plus its audit event.
- Use row-level locking or conditional updates for lifecycle transitions.
- Use a monotonically increasing `row_version` and compare-and-swap update condition to prevent stale administrative writes.
- Use database time for grant validity decisions where possible; define bounded clock assumptions.
- Index tenant + agent, tenant + status, agent + tool + schema + operation, and grant expiry/revocation lookup patterns.
- Deny by default on missing records, invalid status, ambiguous resource scope, expired grants, stale versions, and database/policy-service errors.
- No JSON policy field may contain SQL or be dynamically executed.

The initial migration must specify the exact PostgreSQL version supported, timestamp semantics, isolation assumptions, and rollback strategy before implementation. These are currently open deployment decisions.

## 5. MySQL/InnoDB conformance

MySQL/InnoDB is a first-class target, not a best-effort fallback. Its implementation must preserve:
- Tenant-scoped uniqueness and composite referential integrity.
- Atomic agent/grant mutation plus audit event.
- Correct concurrent grant revocation versus tool authorization semantics.
- Monotonic row-version compare-and-swap.
- Durable commit behavior under the selected server configuration.
- Equivalent fail-closed behavior on database errors and failover.

Do not assume PostgreSQL-specific SQL, partial indexes, JSON operators, locking semantics, or isolation behavior translate directly. Define engine-specific migrations and run the same behavioral conformance suite against both engines.

## 6. Authorization decision algorithm

For each tool invocation:

1. Validate the authentication result and construct trusted actor context outside the model.
2. Resolve the agent using authenticated tenant + agent ID.
3. Require actor-to-agent invocation permission under a separate caller policy.
4. Require agent status = active and identity not expired.
5. Require exact environment match.
6. Resolve an active grant matching exact tool ID, schema version, operation ID, and side-effect class.
7. Evaluate typed resource scope and all grant constraints.
8. Enforce time window, rate/budget limits, and required approval policy.
9. For consequential actions, bind approval to the exact canonical action digest and target; approval must come from an eligible independent principal.
10. Record an authorization decision with policy/grant versions and correlation ID.
11. Only then issue a narrowly scoped execution capability to the tool executor. The model never receives raw connector credentials.

The authorization service must fail closed if identity, policy, grant, resource, approval, or database state is unavailable or ambiguous. A successful authorization decision is not a substitute for durable idempotency, execution reconciliation, or downstream verification.

## 7. Revocation and concurrency semantics

Define a linearization point for authorization relative to grant revocation. The initial safe contract is:
- New tool invocations must observe committed revocation before authorization succeeds.
- A tool invocation already authorized and dispatched may be in flight; revocation does not prove the external side effect was cancelled.
- Consequential execution must re-check the relevant grant/policy at the execution boundary immediately before dispatch.
- In-flight actions are reconciled; do not silently retry an ambiguous operation.
- Credential revocation and agent revocation are separate controls and both must be enforced where applicable.

Tests must use multiple database connections and independent processes. An in-memory mutex is not an acceptable concurrency proof.

## 8. Required tests

### Identity and tenant isolation
- Duplicate agent ID within tenant rejected.
- Cross-tenant registration, lookup, mutation, and invocation denied.
- Tenant in JSON body cannot override authenticated tenant.
- Agent cannot register itself, change owner/status, or grant itself tools.
- Human administrator from tenant A cannot mutate tenant B.

### Grant correctness
- Exact tool, operation, schema, side-effect class, resource, environment and validity interval required.
- Wrong schema or operation denied.
- Resource-prefix confusion and malformed resource selectors denied.
- Revoked/expired grants denied.
- Missing policy or approval service fails closed.
- Approval bound to exact digest/target; changed parameters require new approval.

### Persistence and concurrency
- Concurrent duplicate registration yields one winner.
- Concurrent grant revocation and authorization obey documented linearization semantics.
- Stale row-version update rejected.
- Agent update and audit event commit or roll back atomically.
- Process crash before commit leaves no partial mutation.
- Process crash after commit preserves mutation and audit evidence.
- Restart observes persisted status and grants.
- Database outage and failover uncertainty fail closed.
- PostgreSQL and MySQL pass the same contract suite.

### Security and operations
- Secrets absent from audit records and errors.
- Audit update/delete denied to runtime role.
- Administrative actions require authenticated actor and least privilege.
- Rate limits and budget limits enforced outside the model.
- All decisions correlate to task, agent, tool, policy/grant version and execution ID.

## 9. Acceptance gates

This milestone is complete only when:
1. PostgreSQL schema/migrations and persistent repository are implemented.
2. Server-side authorization is called by the actual tool execution boundary, not only tested as a helper.
3. Tenant and actor context comes from verified authentication middleware.
4. Lifecycle and grant mutations are authenticated, authorized, transactional, and audited.
5. Multi-connection/multi-process tests pass, including revocation races and crash/restart.
6. The same behavioral contract passes on MySQL/InnoDB before claiming dual-engine support.
7. Independent security review assesses the real implementation and threat model.

Until these gates pass, the current in-memory Rust module remains a test-only contract and this document remains an implementation specification.
