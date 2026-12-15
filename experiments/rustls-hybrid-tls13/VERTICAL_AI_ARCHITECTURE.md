# Vertical AI Architecture for AEGIS-PQ

**Status:** Proposed architecture baseline; not an implementation or production-readiness claim.  
**Scope:** Vertical AI models and agent capabilities that use AEGIS-PQ's identity, authorization, cryptographic transport, durable execution, and audit controls.

## 1. Product direction

AEGIS-PQ should support domain-specialized AI systems rather than become a single monolithic model. The product direction takes inspiration from the general idea of vertical AI products and extensible business applications (including Croma.ai and Twenty), without depending on or reproducing their proprietary implementations.

The intended outcome is a platform where a business can deploy domain-focused AI assistants and agents over governed enterprise data and tools, while AEGIS-PQ remains the independent authority and execution-security layer.

## 2. Four-layer architecture

1. **Vertical model layer**
   - Frontier general-purpose models for broad reasoning and language tasks.
   - Domain-specialized models for classification, extraction, prediction, and structured decisions.
   - Tenant-private retrieval over approved enterprise content.
   - Model providers are replaceable; no model vendor is a trust authority.

2. **Agent runtime**
   - Planning, bounded task execution, tool selection, workflow state, and human handoff.
   - Context assembly with tenant, principal, purpose, and resource-level access checks.
   - Typed tool contracts, schema validation, timeouts, budgets, and traceable model/tool versions.
   - Treat model output, retrieved documents, and tool responses as untrusted input.

3. **AEGIS-PQ authority and execution layer**
   - Authenticated workload and user identity; tenant/principal mapping.
   - Policy evaluation, least-privilege tool grants, approval gates, and separation of duties.
   - TLS 1.3 protected service communication under the approved opaque pass-through reference architecture where applicable.
   - Durable idempotency, transactional outbox, worker fencing, reconciliation, and tamper-evident audit evidence.
   - A model may propose an action; it cannot grant itself authority or bypass policy.

4. **Enterprise data and integration layer**
   - PostgreSQL and MySQL/InnoDB as authoritative transactional stores, with equivalent conformance requirements.
   - Qdrant, Milvus, and Elasticsearch as optional retrieval/search systems, never authoritative for authorization, transaction state, or execution outcome.
   - Governed connectors and typed APIs/MCP tools behind the same authorization boundary.

## 3. Initial vertical model families

Build reusable capabilities and evaluate each vertical before expanding:

| Vertical | Candidate capabilities | High-impact action examples requiring policy/approval |
|---|---|---|
| Finance | Invoice extraction, reconciliation suggestions, expense classification, cash-flow explanations | Payment, refund, ledger posting, bank-detail changes |
| CRM and sales | Account research, lead qualification, enrichment, pipeline summaries, follow-up drafting | Sending external messages, changing ownership, issuing quotes |
| Customer operations | Intent classification, response drafting, case summarization, knowledge retrieval | Refunds, account changes, disclosure of customer data |
| HR | Policy Q&A, document extraction, onboarding checklists, skills matching | Hiring decisions, compensation changes, access changes |
| Compliance and risk | Evidence collection, control mapping, anomaly triage, policy comparison | Regulatory filing, account restriction, risk disposition |
| Commerce | Catalog enrichment, order analysis, merchandising recommendations | Price changes, order cancellation, inventory or payout changes |

These are product capability hypotheses, not claims that models are trained, validated, or suitable for regulated decisions. High-impact decisions require human governance and domain-specific validation.

## 4. Model gateway and routing

Introduce a provider-neutral model gateway and registry before adding multiple verticals.

The gateway should:
- Register model/provider identifiers, versions, supported tasks, regions, data-handling terms, and evaluation status.
- Route by task suitability, measured quality, latency, cost, availability, privacy/residency constraints, and output schema compatibility.
- Support explicit tenant and workload policy; never route restricted data to an unapproved provider.
- Enforce request/response size limits, timeouts, rate limits, budget ceilings, and fallback rules.
- Record model, prompt/template, retrieval index, and tool versions for reproducibility.
- Fail closed when policy disallows a provider; do not silently fall back to a less trusted model or region.

Routing is a policy-controlled decision, not an autonomous model decision.

## 5. Retrieval, memory, and enterprise context

- Apply tenant, principal, purpose, and resource authorization before retrieval; filter again before returning results.
- Treat embeddings and vector similarity as relevance signals, not access-control decisions.
- Keep canonical records and transaction state in PostgreSQL/MySQL; vector indexes are derived, rebuildable projections.
- Propagate source deletion, retention, legal hold, and permission changes to indexes with verifiable reconciliation.
- Prevent cross-tenant retrieval, cache leakage, prompt injection, and retrieval of revoked or stale content.
- Separate conversation/task memory from durable business records; define retention and user/tenant deletion semantics.
- Cite source records in generated answers where possible and expose uncertainty or missing evidence.

## 6. Tool execution and authority boundary

Every tool must have a typed schema, declared side-effect class, required scopes, tenant/resource constraints, timeout, idempotency behavior, and audit policy.

Read-only tools may run under narrowly scoped access. Consequential tools must pass AEGIS-PQ authorization independently of model output and must use durable idempotency and reconciliation. Human approval is required where policy says so. Never let a model-generated plan, retrieved text, prompt, or tool result modify its own permissions.

Do not expose raw database credentials or unrestricted SQL, shell, cloud-admin, or payment credentials to a model. Use narrow service APIs and short-lived workload credentials.

## 7. Evaluation and release gates

Each vertical needs:
- A representative, permission-aware evaluation set with documented provenance and privacy controls.
- Task quality metrics (for example extraction accuracy, retrieval relevance, groundedness, and calibrated abstention).
- Security tests for prompt injection, data exfiltration, cross-tenant access, tool misuse, policy bypass, and unsafe fallback.
- Operational tests for latency, cost, rate limits, provider outages, retries, and reproducibility.
- Human review for high-impact outputs and a documented rollback/disable path.
- Versioned model, prompt, retrieval, and tool configurations with auditable release decisions.

A model is not production-approved merely because an integration test or benchmark passes.

## 8. Recommended implementation sequence

1. Define the model gateway/registry contract, provider policy, telemetry, and evaluation harness.
2. Define the agent runtime's typed tool contract and permission-aware context assembly.
3. Add a CRM/customer-operations read-only vertical as the first end-to-end demonstrator.
4. Add finance document extraction and reconciliation suggestions; keep payments and ledger mutations behind explicit approvals and the durable execution boundary.
5. Implement Qdrant as the first optional vector adapter, then validate the same adapter contract against Elasticsearch and Milvus.
6. Add HR, compliance/risk, and commerce capabilities only after their domain evaluations and governance requirements are defined.
7. Consider fine-tuning or tenant-specific adaptation only when data rights, isolation, evaluation, deletion, and model lifecycle controls are established.

## 9. Decisions deliberately left open

- Model vendors, specific frontier or vertical model names, hosting, and inference hardware.
- Whether any model is self-hosted, fine-tuned, or externally hosted.
- Actual enterprise connector set and MCP server implementations.
- Per-vertical regulatory scope, evaluation thresholds, human approval policy, and data residency.
- Production database versions/hosting and vector database deployment topology.
- Whether any detached response-signature mechanism is needed beyond authenticated transport.

These decisions require workload, jurisdiction, threat-model, and deployment evidence. This document does not select a model provider or assert production deployment.

## 10. Acceptance criteria for the first demonstrator

- A model can answer a read-only CRM/customer-operations question using only authorized tenant context.
- Tests prove that a user from tenant A cannot retrieve tenant B content through direct queries, vector search, caches, or tool calls.
- Prompt-injection content cannot expand scopes or invoke ungranted tools.
- Every model and retrieval result is traceable to versioned configuration and source references.
- A consequential tool call is denied unless AEGIS-PQ independently authorizes it; duplicate and ambiguous submissions follow the durable idempotency profile.
- Provider outage, timeout, and disallowed-region scenarios fail safely without unauthorized fallback.
- Evaluation results, limitations, and reviewer sign-off are recorded before any production claim.


## 11. Corrected product references: Corma and Torq

The intended references are [Corma](https://www.corma.ai/) and [Torq](https://torq.io/). These are complementary enterprise AI/automation patterns—not examples of standalone vertical foundation models. This section supersedes the earlier mistaken Twenty reference.

### Corma-inspired capability: SaaS, identity, and IT governance

Corma's public product positioning covers SaaS discovery and management, license/spend optimization, identity and access governance, access reviews, provisioning/deprovisioning, and IT workflow automation. Its materials also describe governing AI-agent identities and access. AEGIS-PQ could support a vertical suite with:

- **SaaS asset intelligence:** discover connected applications, owners, identities, entitlements, licenses, usage, contracts, and shadow-IT evidence from authorized connectors.
- **License and procurement intelligence:** identify unused/duplicate seats, renewals, spend anomalies, and negotiation opportunities; recommend rather than autonomously commit spend.
- **Identity governance:** assemble access-review evidence, detect orphaned/non-human identities, and recommend least-privilege changes.
- **Employee lifecycle automation:** coordinate approved joiner/mover/leaver workflows across HRIS, identity providers, directories, and SaaS applications.
- **AI-agent governance:** inventory agent identities, owners, credentials, scopes, connected tools, and activity; apply least privilege, reviews, and audit evidence.

Provisioning, access revocation, role changes, credential actions, and procurement are consequential. They require typed connector actions, independent policy evaluation, configured approvals, durable idempotency, and reconciliation. Browser automation must be treated as a high-risk connector—not a way around API authorization or approval controls.

### Torq-inspired capability: AI-native security operations and hyperautomation

Torq's public positioning is an AI SOC platform that spans security alert triage, investigation, case management, response, specialized configurable agents, and hyperautomation across integrations. Its materials describe agent coordination, visible/auditable execution, and deterministic workflows alongside agentic reasoning. AEGIS-PQ could support:

- **Security alert triage agent:** normalize and enrich alerts, correlate signals, prioritize cases, and explain verdicts with evidence.
- **Investigation agents:** collect authorized telemetry, build timelines, map evidence to threat frameworks, and summarize likely impact.
- **Case-management agent:** create/update cases, assign owners, track evidence, and coordinate analyst handoffs.
- **Response orchestration agent:** recommend containment/remediation and execute only explicitly authorized, policy-bounded actions.
- **Hyperautomation/workflow builder:** combine event triggers, deterministic steps, conditions, API integrations, and human approval stages.
- **Agent supervisor/orchestrator:** delegate bounded subtasks to specialized agents, enforce budgets and scopes, and provide a complete execution trace.

Security response is especially sensitive: disabling accounts, isolating endpoints, blocking network traffic, rotating secrets, or deleting resources can disrupt operations. Use simulation/dry-run first, then approval-gated execution, with emergency policy, rollback/recovery procedures, and durable audit evidence. Autonomy should expand only per action type after measured precision, false-positive analysis, and operational sign-off.

### Combined AEGIS-PQ product thesis

The combined direction is an **AI-native enterprise governance and operations platform**, with two initial vertical suites:

1. **Corma-like IT and identity governance:** understand and govern applications, human and non-human identities, access, licenses, and employee lifecycle.
2. **Torq-like security operations:** detect, investigate, coordinate, and respond to security events through specialized agents and deterministic workflows.
3. **Shared agent/workflow runtime:** reusable model gateway, agent registry, typed connectors, workflow engine, case/evidence model, evaluation, and observability.
4. **AEGIS-PQ authority and execution plane:** independently authenticate identities, evaluate policy, enforce approvals and least privilege, execute durably, reconcile uncertain outcomes, and audit every consequential action.
5. **Optional model and retrieval providers:** frontier/specialist models and Qdrant/Milvus/Elasticsearch behind governed interfaces.

The differentiation should not be framed as training one giant frontier model. It is the combination of deep domain workflows, connector coverage, governed context, specialized agents, reliable execution, and measurable operational outcomes. Use general frontier models for reasoning where appropriate, smaller task-specific models for classification/extraction where evaluation justifies them, and retrieval/tools for current enterprise context.

### Recommended first implementation sequence

I recommend two connected workstreams, with one shared foundation:

**Foundation first**
- Model/provider gateway and registry, with data residency, tenant policy, versioning, budgets, telemetry, and explicit fallback rules.
- Agent identity registry: owner, tenant, purpose, model/version, tool grants, credential references, scopes, expiry, and review status.
- Typed connector SDK and workflow runtime: read/write classification, schema validation, rate limits, idempotency, approvals, retries, reconciliation, and audit.
- Evidence/case model and permission-aware retrieval; vector indexes remain derived and never authorize access.

**First vertical: Corma-like identity and SaaS governance**
- Start read-only: application/user/entitlement/license inventory and access-review evidence.
- Add explainable recommendations for stale accounts, excess access, unused licenses, and orphaned agents.
- Add simulated joiner/mover/leaver and access-change workflows.
- Only then enable approval-gated provisioning/deprovisioning with connector-specific conformance tests.

**Second vertical: Torq-like security operations**
- Start with alert ingestion, enrichment, deduplication, triage, investigation summaries, and case creation.
- Validate against labeled historical incidents and measure precision/recall, false-positive rates, analyst override rates, and time-to-triage.
- Add deterministic playbooks and analyst-approved response actions.
- Expand to bounded autonomous response only for narrowly defined, reversible actions after independent security review and operational acceptance.

### Non-negotiable architecture boundary

A model or agent may recommend an action; it cannot create its own identity, expand its scopes, approve its own request, or decide that its own output is trustworthy. AEGIS-PQ must authorize every tool action outside the model context. Retrieval results, prompts, documents, alerts, and model outputs are untrusted inputs. Consequential actions use durable idempotency and reconciliation. This is the core role of AEGIS-PQ—not a claim that the platform already implements either product's feature set.

### Official product references checked

- Corma: https://www.corma.ai/ — SaaS management, identity/access governance, license management, employee lifecycle automation, and AI-agent governance.
- Torq: https://torq.io/ai-soc-platform/ — AI SOC, triage, investigation, case management, response, specialized agents, and hyperautomation.

This is a proposed architecture and staged roadmap. It does not claim feature parity, select a model vendor, or state that these capabilities have been implemented or production-validated.
