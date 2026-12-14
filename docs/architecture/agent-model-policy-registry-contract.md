# Agent model-policy registry and dispatch contract

**Status:** Proposed design; not implemented  
**Scope:** PostgreSQL reference architecture in the isolated Rustls hybrid TLS 1.3 experiment  
**Security boundary:** A model policy constrains which model configuration an agent may use. It does not grant tool permissions, authenticate a workload, or replace invocation bindings and tool grants.

## 1. Current-state finding

The current `aegis_authority.agents` table contains a non-null `model_policy_id` text column. The registration repository writes the caller-provided identifier, but the current schema does not define a policy registry, immutable policy revisions, lifecycle state, or a foreign key from an agent to a policy revision. The authenticated-workload dispatch gate rechecks the agent, workload identity, invocation binding, and tool grant, but does not read or validate `model_policy_id`.

Consequently, the identifier is metadata today. It must not be described as an enforced policy or used as evidence that a model is approved.

## 2. Authority model

Keep these controls separate:

- **Workload identity:** proves which service workload authenticated.
- **Invocation binding:** identifies which principal may invoke the agent in a given environment.
- **Tool grant:** authorizes a specific tool, operation, schema, side-effect class, and resource scope.
- **Agent model policy:** constrains the model/runtime configuration the agent may use.
- **Model artifact/endpoint registry:** identifies the actual model artifact or provider endpoint and its provenance.

A model, prompt, RAG result, tool output, or model-generated explanation is untrusted input. None may create, elevate, or reinterpret identity, policy status, invocation bindings, or tool grants. A model policy can narrow execution but can never widen a tool grant.

## 3. Proposed durable records

The implementation proposal should introduce tenant-scoped, versioned records with composite tenant keys and forced row-level security:

1. **Policy identity** — stable `policy_id`, tenant, human-readable name, owner, and lifecycle status.
2. **Immutable policy revision** — `policy_id`, monotonically increasing `policy_version`, canonical policy document, 32-byte content digest, schema version, creation actor/time, and optional supersession metadata. Published revisions are immutable.
3. **Agent binding** — exact `agent_id` to `policy_id` and `policy_version`, with environment, status, validity window, and audit metadata. Binding changes must be explicit, versioned lifecycle operations.
4. **Model reference** — a typed, versioned reference to an approved model artifact or provider endpoint, with provenance and deployment constraints. A model name alone is not an artifact identity.

Use composite foreign keys that include `tenant_id`; never resolve a policy by a globally supplied ID. Do not add a mutable policy JSON blob directly to the agent row.

## 4. Policy document semantics

The policy schema should be typed and versioned. At minimum it should be able to constrain:

- allowed model artifact/provider references;
- allowed deployment locations (private, customer-managed, or approved external);
- data classification and permitted data egress;
- permitted tools/capabilities as an upper bound, never a grant;
- prompt/RAG isolation and retention constraints;
- required human approval classes for consequential actions;
- model version pinning and change-control requirements.

Unknown fields, unsupported schema versions, missing required values, invalid digests, and unresolved model references must fail closed. Do not interpret arbitrary natural-language policy text as executable authorization logic.

## 5. Dispatch-time contract

Before an execution intent can transition from `leased` to `dispatching`, the trusted runtime must:

1. Resolve the agent's exact active policy binding using the authenticated tenant context.
2. Verify that the referenced immutable policy revision exists, is published/active, valid for the agent environment, and has the expected digest.
3. Verify the selected model artifact/runtime is allowed by that exact revision.
4. Apply the policy as an additional constraint; separately recheck workload identity, agent lifecycle, invocation binding, tool grant, resource scope, lease owner, and fencing token.
5. Record the exact policy ID, revision, digest, model artifact reference, and decision evidence with the execution/audit record.

The database dispatch transaction should lock the policy identity/revision and binding rows with a stable lock order (after documenting the global lock order) so a concurrent policy disablement or binding replacement cannot race past the dispatch linearization point. A policy change that wins before the lock must cause denial; a dispatch that wins the lock first may proceed under the exact revision it validated, subject to the documented transaction boundary.

Policy lookup errors, missing bindings, disabled/revoked/expired policies, environment mismatch, unsupported policy schema, digest mismatch, or unapproved model references must deny dispatch and leave the intent leased. No provider/network side effect belongs inside this transaction.

## 6. Lifecycle and audit

Define explicit create, publish, activate, disable, revoke, and supersede operations. Published revisions are immutable; changes create a new revision. Re-enabling a revoked revision should not be a supported lifecycle shortcut. Binding changes require an authorized administrator context, optimistic concurrency, and append-only audit events.

Audit events should capture actor, tenant, agent, old/new binding, policy ID/version/digest, reason, timestamp, and correlation ID. Do not log prompts, secrets, credentials, or raw sensitive payloads as policy evidence.

## 7. Migration and compatibility

The existing `agents.model_policy_id` values are unverified identifiers. A migration must not silently treat them as valid published policies. Before enforcing a foreign key or dispatch check:

- inventory existing values per tenant;
- define a reviewed, explicit backfill mapping to policy identities and immutable revisions;
- quarantine unresolved values and keep affected agents non-dispatchable;
- preserve tenant isolation and avoid cross-tenant ID reuse;
- provide rollback and migration smoke tests.

The implementation should choose either a normalized binding table or a carefully constrained exact revision FK. Do not leave two competing sources of truth.

## 8. Required tests before enforcement claims

- tenant A cannot read, bind, or dispatch using tenant B's policy;
- absent tenant context denies access;
- missing, disabled, revoked, expired, wrong-environment, wrong-version, or digest-mismatched policy denies dispatch;
- unapproved model artifact/provider and unsupported policy schema deny dispatch;
- a model output cannot alter the policy binding or tool grant;
- concurrent policy disablement and binding replacement serialize against dispatch;
- allowed policy + valid model reference + valid workload/binding/grant succeeds as a positive control;
- denial leaves execution in `leased`, with no provider transport call;
- immutable revision and append-only audit protections survive attempted mutation.

## 9. Explicit non-goals

This design does not implement a policy engine, model registry, model gateway, model evaluation pipeline, AI threat detection, autonomous SOC response, or production-grade governance. It does not establish that any model is safe, accurate, compliant, or independently audited. It does not enable external dispatch.

## 10. Acceptance criteria for a future implementation PR

- schema and lifecycle contract reviewed before migration;
- tenant-scoped immutable policy revisions and agent bindings exist;
- legacy `model_policy_id` values are explicitly reconciled;
- trusted registration/update APIs cannot accept model-generated policy changes;
- dispatch revalidates and locks the exact policy revision and binding;
- deterministic negative, positive, concurrency, RLS, and migration tests pass on the exact PR head;
- documentation accurately distinguishes implemented enforcement from design intent.
