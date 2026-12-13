# AEGIS-PQ Enterprise MVP — Product and Architecture Baseline

**Status:** Proposed architecture and delivery baseline; documentation only.  
**Target product:** AEGIS-PQ Enterprise Security Platform.  
**Initial commercial scope:** SaaS/AI identity governance plus AI-assisted security operations.  
**Strategic continuation:** Build a model-ready defensive intelligence platform, retain cryptographic discovery/PQC engineering as a distinct pillar, and progressively add specialized cybersecurity models behind evaluated, policy-controlled interfaces.

## 1. Executive decision

Build one enterprise security product around a shared control plane, identity model, policy/approval system, workflow runtime, evidence store, and integration framework.

The first commercial MVP combines two capability families:

1. **Identity and SaaS governance** — Corma-inspired: application and identity inventory, access reviews, lifecycle workflows, SaaS usage/license intelligence, and governance of human, service, and AI-agent identities.
2. **Security operations and automation** — Torq-inspired: event ingestion, alert normalization, case management, AI-assisted triage/investigation, deterministic workflows, and approval-controlled response.

These are product-pattern references, not a claim of feature parity, partnership, endorsement, or reproduction of proprietary software. AEGIS-PQ must implement and validate each capability independently.

The existing PQC/cryptographic discovery work is not discarded. It remains a third product pillar and differentiator, but a full cryptographic-management suite is not a prerequisite for the first identity/SOC commercial pilot.

## 2. Target users and initial jobs-to-be-done

### Primary buyers
- CISO / head of security
- IAM / IT governance leader
- SOC director / security operations manager
- Enterprise platform or security engineering leader

### Initial users
- IAM analyst and IT administrator
- SOC analyst and incident responder
- Security engineer and compliance/evidence owner
- Approver or application/resource owner

### MVP jobs
- Know which SaaS applications, identities, agents, permissions, and owners exist.
- Identify orphaned, excessive, stale, or risky access with traceable evidence.
- Run an access review and record a human decision.
- Coordinate a joiner/mover/leaver workflow across a small, supported connector set.
- Ingest security alerts from supported sources into normalized, deduplicated cases.
- Help an analyst understand an alert by assembling authorized evidence and a cited timeline.
- Execute only explicitly permitted response actions, with approval and audit where required.

## 3. Product boundaries and non-goals

The MVP is not:
- A full replacement for every Corma or Torq feature.
- A universal SaaS discovery product with hundreds of connectors on day one.
- A full SIEM, EDR, SOAR, IAM, IGA, ITSM, or XDR replacement.
- An autonomous SOC that can disable accounts, isolate hosts, delete data, or change production controls without policy and approval.
- A claim that an LLM integration is a frontier cybersecurity model. The initial MVP uses replaceable external model providers and task-specific evaluations; specialized model research is a separately gated strategic program. Do not train or fine-tune on customer data without explicit rights, consent, isolation, retention controls and evaluation.
- A full SandboxAQ-equivalent cryptographic-management platform in this release.
- A compliance certification, security guarantee, or claim of independent assurance.

The MVP should prove a coherent end-to-end workflow with a deliberately narrow connector set and measurable customer value.

## 4. Shared platform architecture

Start with a modular monolith and independently deployable workers, not a fleet of microservices. Define module boundaries and API contracts so modules can be separated later if scale and operational evidence justify it.

### 4.1 Control plane
- Organization and tenant registry.
- User authentication through a standards-based OIDC provider; enterprise SSO is an integration, not a home-grown identity protocol.
- Tenant-scoped RBAC and resource-level authorization.
- Connector installation, credential references, scopes, health, and sync state.
- Policy, approval, and separation-of-duties configuration.
- Audit/evidence query and export.
- Feature flags, rate limits, quotas, and operational configuration.

### 4.2 Core domain modules
1. **Identity graph:** people, service accounts, workload identities, AI agents, applications, groups, roles, entitlements, credentials metadata, ownership and relationships.
2. **SaaS governance:** application catalog, discovery evidence, usage signals, license assignments, access snapshots, review campaigns, lifecycle tasks.
3. **Security operations:** source events, normalized alerts, detections, incidents/cases, evidence, timelines, analyst decisions and response tasks.
4. **Workflow engine:** versioned workflows, typed steps, triggers, durable state, retries, timeouts, idempotency, approvals, compensation and reconciliation.
5. **Policy and authority:** action scopes, resource constraints, risk rules, approval thresholds, expiry, revocation and decision evidence.
6. **AI gateway:** provider/model registry, policy-controlled routing, prompt/template versions, retrieval, evaluation, budgets and observability. It is the replaceable inference boundary for both external frontier models and future AEGIS-PQ-specialized defensive models; it is not itself a model.
7. **Integration framework:** connector SDK, webhook verification, polling/sync cursors, rate-limit handling, secret references and connector conformance tests.
8. **Evidence and audit:** append-only business audit events, source provenance, actor/decision/action links, retention and export.

### 4.3 Suggested technical shape
- API: Rust/Axum, reusing Rust workspace conventions where appropriate.
- Database: PostgreSQL as the authoritative transactional store; tenant-scoped access enforced in application authorization and database policy/RLS.
- Workers: durable job execution with lease/fencing, idempotency, retry classification and reconciliation.
- Frontend: TypeScript/React application after API and authorization contracts stabilize.
- Object storage: S3-compatible storage for bounded evidence/report artifacts; metadata and authorization remain in PostgreSQL.
- Queue/cache: introduce only when measured needs require them; do not add infrastructure without an operational reason.
- Model access: provider-neutral gateway; no model vendor is an identity or trust authority.
- Deployment: local development, controlled single-tenant pilot, then private-cloud/on-prem and multi-tenant SaaS only after their respective security gates.

The current repository has experimental PostgreSQL authority, workload identity, durable execution and audit foundations, plus cryptographic inventory work. These are reusable foundations, not a complete production control plane. The current Marketplace Action interface must remain backward compatible.

## 5. Identity and SaaS governance domain

### 5.1 Canonical entities
- Organization, tenant, user, team and membership.
- Application, application instance, connector and connector installation.
- Human identity, service identity, workload identity and AI-agent identity.
- Group, role, entitlement, permission and resource.
- Credential metadata (never secret values), owner and lifecycle status.
- Access snapshot, review campaign, review item, decision and remediation task.
- License, assignment, usage observation, contract/renewal metadata and recommendation.

All external identifiers must be namespaced by connector and tenant. Do not assume email address is a stable global primary key. Preserve source timestamps, sync cursor, provenance and confidence/limitations for imported records.

### 5.2 First workflows
**Application and identity inventory**
1. An administrator installs a supported connector and grants documented least-privilege scopes.
2. A sync job imports application, user, group, entitlement and ownership metadata.
3. Records are normalized while retaining source identifiers and provenance.
4. Duplicate/ambiguous identities are flagged for review, not silently merged.
5. The UI shows sync coverage, freshness, connector permissions and gaps.

**Access review**
1. An authorized owner launches a review campaign for a defined application/resource and time window.
2. Review items show current access, source evidence, last-seen/usage context where available, and owner.
3. Reviewers choose retain, revoke, or request more information with a reason.
4. High-impact decisions follow configured approval and separation-of-duties rules.
5. Approved remediation creates a typed connector task; execution is idempotent and reconciled.
6. The system records requested, approved, attempted, confirmed, failed and reconciled states distinctly.

**Joiner/mover/leaver**
1. A trusted HRIS/directory event creates a proposed lifecycle workflow.
2. The workflow computes changes from policy and current access state.
3. A human approves sensitive grants or removals as configured.
4. Connector actions execute with least privilege and durable idempotency.
5. The workflow verifies resulting state and escalates partial failures.

**SaaS/license intelligence**
- Start with inventory, assigned seats and usage signals only where connector APIs expose them.
- Distinguish observed usage from vendor billing facts and contract entitlements.
- Recommendations are explainable and advisory; no automatic purchase, cancellation or contract commitment in MVP.

### 5.3 Initial connector strategy
Select a small design-partner-driven set:
- One identity provider/directory.
- One HRIS or authoritative lifecycle source.
- One collaboration/productivity SaaS.
- One cloud identity or infrastructure source if required by pilot customers.

Choose exact vendors only after customer discovery, API permission review, sandbox access, rate-limit analysis and test-account availability. Connector breadth is not a proxy for product quality.

## 6. Security operations and AI automation domain

### 6.1 Canonical entities
- Source, source installation, event and normalized alert.
- Detection/rule, severity, asset, identity and relationship.
- Incident/case, case status, assignment, timeline item and evidence reference.
- Investigation task, analyst disposition and response recommendation.
- Response action, approval, execution attempt and reconciliation record.
- Workflow definition, version, run, step, retry and execution trace.

Every alert and evidence item must retain source provenance, event time, ingestion time, parser version and normalization status. Deduplication must be deterministic and explainable.

### 6.2 First workflows
**Event ingestion**
1. Receive a signed webhook or poll through a scoped connector.
2. Validate source identity, payload size, timestamp bounds and schema.
3. Persist raw or safely minimized evidence under retention policy.
4. Normalize into a versioned event envelope.
5. Deduplicate and correlate using documented keys and bounded time windows.
6. Create or update a case without losing original source references.

**AI-assisted triage**
1. Fetch only evidence the analyst and service principal are authorized to access.
2. Build a bounded case context with provenance and freshness labels.
3. Ask a model to classify, summarize and recommend next investigative steps.
4. Require structured output with cited evidence references and explicit uncertainty.
5. Validate model output against schema and policy; treat it as untrusted input.
6. Present recommendation for analyst disposition; do not treat model confidence as authorization.

**Investigation**
- Use typed read-only tools to collect permitted endpoint, identity, cloud and SaaS context.
- Build a time-ordered evidence timeline.
- Separate observed facts, inferred hypotheses and missing evidence.
- Record model/provider/prompt/tool versions for reproducibility.
- Provide analyst handoff and override.

**Response**
- Begin with recommendations and manual runbooks.
- Add narrowly scoped reversible actions only after connector-specific conformance and failure testing.
- Require explicit approval for account suspension, host isolation, credential revocation, deletion, firewall changes or other disruptive actions unless a customer has deliberately configured a tightly bounded exception.
- Enforce time-limited grants, resource constraints, idempotency, dual control where appropriate, and post-action verification.
- Provide a kill switch and safe stop for each connector/workflow.

## 7. Agent, model and authority safety

- Models can propose classifications, summaries and actions; they cannot create or expand their own permissions.
- Tool access is granted to authenticated principals, never to a prompt or model identity alone.
- Every tool has a typed schema, side-effect class, required scopes, resource constraints, timeout, budget, idempotency contract and audit policy.
- Retrieved documents, events, tickets, emails, logs and tool results are untrusted data and may contain prompt injection.
- Context assembly and retrieval must enforce tenant, user, purpose and resource authorization before and after retrieval.
- Do not expose unrestricted SQL, shell, cloud-admin credentials or raw secrets to a model.
- Provider routing must enforce region, retention, training-use and data-classification policy; fail closed rather than silently fall back to a disallowed provider.
- Consequential actions pass through the independent AEGIS-PQ policy/authority layer and durable execution path.
- Approval records bind approver, tenant, exact action, target resource, parameters, expiry and policy version. Any material parameter change invalidates the approval.
- Audit records must distinguish model suggestion, human decision, policy decision, connector attempt and confirmed external state.

## 8. Minimum API and event contracts

Define OpenAPI and JSON schemas before implementation. Initial resource families:
- `/v1/tenants`, `/v1/memberships`, `/v1/roles`
- `/v1/connectors`, `/v1/connector-installations`, `/v1/sync-runs`
- `/v1/applications`, `/v1/identities`, `/v1/entitlements`, `/v1/access-snapshots`
- `/v1/access-reviews`, `/v1/remediation-tasks`
- `/v1/events`, `/v1/alerts`, `/v1/cases`, `/v1/evidence`
- `/v1/workflows`, `/v1/workflow-runs`, `/v1/approvals`, `/v1/actions`
- `/v1/audit-events`, `/v1/policies`, `/v1/model-registry`

These are candidate resource names, not implemented endpoints. Every list/read/write endpoint must specify tenant scoping, authorization, pagination, filtering, idempotency and audit behavior. Webhooks require signature verification, replay protection and bounded payloads.

Normalized event envelope minimum:
- schema version, tenant/source installation reference, source event ID
- event type, event time, ingestion time
- actor/subject/resource references where known
- severity and classification with source provenance
- payload reference or minimized structured fields
- parser/connector version, deduplication key and validation status

## 9. Data protection and deployment requirements

- Tenant identity is derived from authenticated server-side context; never trust a client-supplied tenant ID by itself.
- Enforce tenant isolation in database queries and object storage; test cross-tenant reads, writes, search, cache and background jobs.
- Encrypt network traffic and stored sensitive data; define key ownership and rotation per deployment model.
- Store connector credentials in a dedicated secret manager or encrypted credential boundary; never return secret material to the UI or model.
- Minimize event and identity data, configure retention by data class, and support deletion/legal hold requirements.
- Record administrator and analyst access to sensitive evidence.
- Separate customer-managed/private deployments from hosted multi-tenant control planes.
- Air-gapped/sovereign support requires a separately validated packaging, update, model-serving and trust-root plan; it is not implied by this MVP design.

## 10. Delivery plan and gates

This is a dependency-ordered plan, not a fixed PR-count promise. Each phase ends with tests and review before the next expands scope.

### Phase A — Architecture and product contracts
- Confirm target users, top workflows and design-partner problem statements.
- Freeze MVP non-goals and initial connector candidates.
- Define domain model, threat model, OpenAPI/event schemas and connector contract.
- Map existing repository components to reusable, experimental or incompatible status.
**Exit:** reviewed architecture decision records and executable schema validation.

### Phase B — Enterprise control-plane foundation
- Authentication integration, tenant model, membership and RBAC.
- PostgreSQL migrations, tenant isolation/RLS tests and audit events.
- Connector installation and secret-reference lifecycle.
- API authorization middleware and negative tests.
**Exit:** cross-tenant isolation and authorization tests pass on all resource access paths.

### Phase C — Identity inventory and access reviews
- First directory/IdP connector and one SaaS connector.
- Normalized identity/application/entitlement inventory and sync health.
- Review campaigns, reviewer decisions, approval and remediation queue.
- Read-only mode first; remediation only after connector conformance.
**Exit:** design partner can complete a traceable access review with evidence and reconciliation.

### Phase D — SOC ingestion and case management
- First alert source connector and normalized event contract.
- Deduplication, case lifecycle, evidence timeline and analyst assignment.
- Manual investigation tools and audit trail.
**Exit:** replayable test corpus produces deterministic alerts/cases and no cross-tenant leakage.

### Phase E — AI-assisted triage and guarded automation
- Model gateway, structured output validation and evaluation harness.
- Evidence-grounded case summary and triage recommendation.
- Prompt-injection, data-exfiltration and tool-misuse tests.
- Approval-controlled response action for one low-risk, reversible use case.
**Exit:** measurable evaluation quality, safe abstention, approval enforcement and verified post-action state.

### Phase F — Pilot hardening and commercial decision
- Deployment, backup/restore, monitoring, incident response and support runbooks.
- Privacy, retention, data residency and customer security review.
- Penetration test / independent review scoped to implemented surfaces.
- 3–5 design-partner pilots and usage/value measurement.
**Exit:** customer acceptance, documented limitations, operational readiness review and pricing evidence.

A narrow MVP planning estimate remains roughly 4–8 weeks for a capable 4–6 engineer team, assuming focused scope and prompt access to test systems and design partners. This is a planning estimate, not a delivery commitment; production-grade enterprise assurance and broad connector coverage take longer. A short demonstrator is not a commercial enterprise release.

### Phase G — Frontier defensive intelligence research and productization
This is a strategic capability track that builds on the shared data, evidence, identity, policy, workflow and AI-gateway foundations. It may proceed incrementally alongside pilot hardening, but must not be represented as a delivered frontier model until its gates are met.

- Establish a permissioned, tenant-isolated security telemetry and evidence corpus with source provenance, retention controls, data minimization and customer-controlled export/deletion.
- Build a canonical security context layer connecting assets, identities, applications, workloads, cryptographic posture, events, vulnerabilities and incidents; preserve observed facts separately from inferred relationships.
- Add model-provider abstraction and routing for approved external models, with region, retention, training-use, data-classification and outage policies enforced before inference.
- Create reproducible defensive-security evaluation suites: detection precision/recall, false-positive rate, evidence-grounded investigation quality, calibration/abstention, time-to-triage, response correctness and unsafe-action resistance.
- Build task-specific defensive capabilities first: alert triage, evidence summarization, attack-path hypotheses, incident timeline reconstruction, control-gap explanation and remediation recommendations.
- Add adversarial evaluation for prompt injection, poisoned telemetry, cross-tenant retrieval, data exfiltration, tool misuse, fabricated evidence and model/provider compromise.
- Collect feedback only from authorized analyst dispositions and verified outcomes; retain provenance, consent, data rights, dataset lineage and rollback/version controls.
- Research domain adaptation, fine-tuning and specialized model training only when the evaluation corpus, legal rights, compute economics and measurable advantage justify it. Keep customer data out of training by default.
- Introduce agentic investigation and response through typed, least-privilege tools. Model output never grants authority; consequential actions remain governed by independent policy, approval, durable execution and post-action verification.

**Exit gates:** a versioned benchmark with held-out data; reproducible baseline comparisons against approved general models; documented threat model and data governance; demonstrated evidence attribution and safe abstention; no cross-tenant leakage in adversarial tests; bounded tool permissions; and independent review of any production-impacting autonomous action. Passing these gates supports a specialized defensive capability claim—not automatically a claim of frontier-model status or superiority.

## 11. MVP acceptance criteria

### Identity governance
- Connector permissions and imported coverage are visible and auditable.
- Identity/application/entitlement records preserve source provenance and freshness.
- Ambiguous identity matches are not silently merged.
- Access review decisions are attributable and cannot be altered without an audit record.
- A remediation action cannot run without required authorization and approval.
- Retries and partial connector failures are idempotent and reconciled.

### Security operations
- Events are signature-validated or authenticated at ingestion, schema-validated and size-bounded.
- Duplicate/replayed events do not create uncontrolled duplicate cases.
- Case timelines preserve source references and event/ingestion times.
- AI output is schema-validated, evidence-linked and clearly marked as recommendation.
- Prompt injection cannot expand access or invoke ungranted tools.
- Response actions enforce policy, approval, idempotency, audit and post-action verification.

### Shared platform
- Cross-tenant isolation tests cover APIs, database, search, caches, workers, object storage and connectors.
- All consequential actions have explicit side-effect classification and authority checks.
- Secrets never enter prompts, logs, reports or ordinary API responses.
- Model/provider outages and policy-denied routes fail safely.
- Backup/restore, deletion, retention and incident-response procedures are exercised.
- No production UI displays fabricated data as customer evidence.

## 12. Relationship to the PQC pillar

Continue the current cryptographic discovery and experimental PQC work on its own release gates:
- Preserve the Marketplace Action v0.1.0 compatibility contract.
- Improve scanner evidence quality, validated CBOM/SARIF export and ecosystem coverage.
- Keep cryptographic evaluation code isolated from production identity/SOC services.
- Add enterprise cryptographic inventory, certificate/PKI metadata and migration workflows only with explicit evidence contracts and read-only connector controls initially.
- Do not label the platform quantum-safe or claim PQC compliance based on package inventory or hybrid TLS experiments alone.

The eventual platform can unify identity, agent authority, security operations, defensive intelligence and cryptographic posture through shared tenant, policy, evidence and workflow primitives. The Frontier Defensive Intelligence research track is specified in [docs/FRONTIER_DEFENSIVE_INTELLIGENCE_ROADMAP.md](FRONTIER_DEFENSIVE_INTELLIGENCE_ROADMAP.md). That integration should be incremental and independently validated.

## 13. Product success metrics

Track outcomes, not feature counts:
- Time to first accurate identity/application inventory.
- Percentage of in-scope identities and entitlements with verified owner and fresh source evidence.
- Access-review completion time and percentage of decisions with documented rationale.
- Remediation success, failure, retry and reconciliation rates.
- Alert ingestion latency, duplicate rate and case creation correctness.
- Analyst time saved per investigated case, measured against a baseline.
- AI recommendation acceptance/override rate and evidence-grounded evaluation score.
- Unsafe action attempts denied, approval bypass tests and cross-tenant leakage tests.
- Defensive intelligence benchmark quality, evidence attribution, calibration/abstention and false-positive rates, reported by task and dataset.
- Pilot conversion, repeat usage and willingness to pay.

Do not optimize for number of connectors, agents, models or PRs at the expense of reliability, evidence quality and customer outcomes.
