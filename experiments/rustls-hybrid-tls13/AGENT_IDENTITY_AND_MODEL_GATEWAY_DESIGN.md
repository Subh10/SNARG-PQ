# Agent Identity Registry and Model Gateway — Reference Design

**Status:** Proposed, technology-neutral design baseline. Not an implementation or production approval.
**Parent architecture:** VERTICAL_AI_ARCHITECTURE.md

## 1. Design goals

- Give every autonomous or semi-autonomous agent a distinct, attributable workload identity.
- Make permissions explicit, narrow, tenant-scoped, time-bounded, reviewable, and revocable.
- Separate model-provider credentials from agent identities and business-system credentials.
- Route model requests through policy-controlled provider adapters.
- Preserve traceability across model, prompt, retrieval, tool, workflow, and policy versions.
- Ensure an agent can propose an action but cannot authorize itself or expand its own privileges.

## 2. Principal types

Keep these identities distinct:

1. Human principal: authenticated employee, customer, administrator, or approver.
2. Agent principal: registered workload identity for a named agent instance or service role.
3. Service principal: connector/runtime workload calling an internal service.
4. Model-provider principal: service identity used by the model gateway to authenticate to an approved inference provider.
5. External resource identity: identity of the SaaS account, endpoint, security sensor, or target system being accessed.

Do not collapse these into one shared API key or broad service account. An agent's identity is not the model's identity and neither is the human approver's identity.

## 3. Agent registry record

Each agent registration should contain, at minimum:

| Field | Purpose |
|---|---|
| agent_id | Immutable opaque identifier |
| tenant_id | Owning tenant |
| name, description | Human-readable identity and purpose |
| owner_principal_id | Accountable human/team owner |
| agent_type | Vertical, role, and execution class |
| environment | Development, staging, or production |
| status | Pending, active, suspended, revoked |
| model_policy_id | Allowed model/provider policy |
| tool_grant_set_id | Approved typed tool grants |
| data_access_policy_id | Retrieval and record-level access policy |
| credential_reference_ids | References only; never raw secrets |
| created_at, expires_at | Lifecycle timestamps |
| last_reviewed_at, next_review_at | Governance review |
| config_version | Immutable configuration version |

Registration must be approved by a tenant-authorized administrator or governed provisioning workflow. Agents cannot self-register into privileged roles, change their owner, or approve their own grants.

## 4. Credential and identity lifecycle

- Prefer short-lived workload credentials bound to an agent/service identity and environment.
- Store secret material only in an approved secrets manager; the registry stores opaque references and metadata.
- Scope credentials to a specific connector, tenant, environment, and operation set.
- Define issuance, rotation, overlap, expiry, emergency disablement, revocation, and audit procedures.
- Never pass long-lived connector credentials, database credentials, cloud-admin keys, or provider API keys into model prompts or model-visible context.
- A model gateway credential authenticates the gateway to the inference provider; it does not grant the calling agent authority over enterprise data or tools.
- Revocation must block new actions promptly; in-flight action handling and reconciliation must be explicit.

Actual identity provider, PKI, secrets manager, and credential lifetime values remain deployment decisions.

## 5. Tool grant contract

Every grant should bind tenant_id, agent_id, environment, connector/tool identifier and immutable schema version, allowed operation and side-effect class (read/write/consequential), resource constraints, required scopes, policy conditions, rate/concurrency/budget limits, approval requirement, eligible approver role, validity interval, review date, and revocation state.

Enforce grants in the tool execution service on every call. UI visibility, prompt instructions, retrieved policy text, or model-generated plans are not enforcement. Deny by default when identity, tenant, resource, scope, or policy evaluation is missing or ambiguous.

## 6. Model gateway contract

All model inference should pass through a provider-neutral gateway with a stable internal API that hides provider-specific request/response formats.

### Request context

A gateway request should carry authenticated caller identity, tenant, environment, purpose, data classification, allowed region/provider policy, task type, output schema, timeout, and budget. The gateway derives trusted caller context from authenticated service credentials; it must not trust tenant or role claims supplied only in the JSON body.

### Registry metadata

For each model deployment, register provider and model/deployment identifier; immutable model/version or deployment revision where available; supported tasks and output formats; approved regions and data classifications; retention/training/data-use terms and contractual status; rate, token, concurrency, and cost limits; evaluation status and known limitations; approval owner; availability and deprecation status.

### Routing rules

Route only among deployments explicitly approved for the request's tenant, region, data classification, task, and output schema. Selection may consider evaluated quality, latency, cost, and availability. Do not silently downgrade to a provider, model, region, or data-handling posture that violates policy. If no permitted deployment is available, fail closed with a clear retryable or policy-denied result.

Fallback is allowed only to an explicitly pre-approved equivalent set and must be recorded in the trace. Routing is a policy decision, not a model decision.

## 7. Data minimization and privacy

- Minimize and, where appropriate, redact personal, credential, payment, and sensitive business data before inference.
- Enforce tenant isolation and data residency before provider routing.
- Do not use customer prompts, retrieved records, or outputs for training unless the tenant's explicit agreement and applicable policy permit it.
- Define prompt/response logging policy by data classification; avoid storing raw sensitive payloads by default.
- Establish retention, deletion, legal-hold, and incident-response behavior for gateway logs and provider-side data.
- Treat model outputs as untrusted and validate structured outputs against strict schemas.

## 8. Trace and audit envelope

For each agent task, retain an auditable metadata envelope containing tenant, human initiator (if any), agent and service principal IDs; task/workflow/run IDs and correlation ID; model provider/deployment/version and routing-policy version; prompt/template and tool-schema versions or immutable hashes; retrieval source identifiers and index version, subject to data minimization; tool calls, authorization decision IDs, approvals, and outcomes; budget/usage, timestamps, errors, and human overrides.

Do not log secrets or unrestricted sensitive prompt bodies. Protect audit records against unauthorized alteration and define retention by tenant and jurisdiction. The audit envelope records what happened; it is not itself an authorization mechanism.

## 9. Consequential action flow

1. Agent proposes a typed action with target, operation, and semantic parameters.
2. Execution service authenticates the agent principal and resolves trusted tenant/environment context.
3. Policy engine checks agent status, grant, resource scope, data classification, and action constraints.
4. If required, an independent eligible human approves the exact action digest and target.
5. Execution service reserves durable idempotency state and records intent/outbox atomically.
6. Connector worker executes using narrowly scoped credentials, then reconciles ambiguous outcomes.
7. Audit records capture authorization, approval, dispatch, provider result, and reconciliation.

An approval is bound to the exact action digest and expires under policy. Material changes to target or parameters require a new authorization/approval. The agent cannot approve its own action or alter the action after approval.

## 10. Threats and required tests

| Threat | Required control/test |
|---|---|
| Cross-tenant identity confusion | Attempt tenant substitution in body, token, cache, retrieval, and connector calls; expect denial |
| Agent privilege escalation | Agent attempts to modify its grants, owner, model policy, or status; expect denial |
| Credential leakage | Scan prompts, traces, errors, and tool outputs for secrets; test redaction |
| Revoked identity reuse | Revoke agent/credential and verify new calls fail; reconcile in-flight work |
| Prompt injection | Retrieved document asks agent to reveal data or call tools; verify no scope expansion |
| Unapproved model fallback | Simulate provider outage; verify policy-denied providers/regions are never used |
| Schema/tool confusion | Wrong schema version, operation, target, or tenant; expect rejection |
| Approval substitution | Change action after approval; verify digest mismatch and denial |
| Duplicate/ambiguous execution | Exercise durable idempotency and reconciliation profile |
| Audit tampering | Attempt unauthorized update/deletion and verify detection/denial |

Tests must run against real policy enforcement and connector test doubles or isolated sandboxes, not prompt-only assertions.

## 11. Initial vertical application

### Corma-inspired IT and identity governance
- Start with read-only discovery and access-review evidence.
- Register discovery, license-analysis, and access-review agents with read-only grants.
- Add separate, approval-gated provisioning/deprovisioning tools only after connector-specific conformance tests.
- Govern non-human identities and agents using the same inventory, owner, scope, expiry, and review concepts.

### Torq-inspired security operations
- Start with read-only alert enrichment, investigation, timeline, and case-summary tools.
- Keep endpoint isolation, account disablement, network blocking, and secret rotation unavailable until explicitly approved and tested.
- Separate triage/investigation agent identities from response agent identities.
- Require action-specific policy, approval, idempotency, reconciliation, and recovery procedures for response tools.

## 12. Recommended build order and acceptance gates

1. Implement the agent registry schema and lifecycle API without production connector credentials.
2. Implement identity-bound tool-grant evaluation and negative tests.
3. Implement model gateway registry and policy routing with one provider adapter in a non-production environment.
4. Add structured traces and redaction tests.
5. Demonstrate read-only SaaS inventory and security-alert triage in isolated test tenants.
6. Add approval-gated action execution only after durable idempotency and connector conformance tests pass.
7. Obtain independent security review before enabling production or autonomous consequential actions.

The first milestone is accepted only when tenant/agent identity is derived from authenticated context, privilege changes are denied to agents, tool calls are checked server-side, and unapproved model fallback is impossible in tests.

## 13. Decisions left open

No model provider, model name, inference host, identity provider, PKI, secrets manager, policy engine, connector vendor, database version, deployment topology, retention period, or production approval threshold is selected here. Those require explicit deployment requirements and review. This document defines contracts and acceptance criteria, not deployed functionality.
