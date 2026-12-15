# Sovereign AI Cybersecurity and Defence Readiness Strategy

**Status:** Proposed product strategy and engineering roadmap; not an implementation, certification, accreditation, or procurement-eligibility claim.  
**Branch:** `experiment/rustls-hybrid-tls13-harness`  
**Strategic direction:** Sovereign-first, model-independent, AI-enabled cybersecurity and enterprise governance.

## 1. Executive decision

AEGIS-PQ should become a sovereign AI cybersecurity and enterprise-governance platform with two product pillars built on one independently governed security and execution foundation:

1. **Enterprise Cybersecurity and IT Governance** — a Corma-inspired suite for SaaS discovery, identity and access governance, non-human/AI-agent governance, security posture, compliance evidence, and IT lifecycle automation.
2. **Sovereign Security Operations and Defence** — a Torq-inspired AI SOC and cyber-defence suite for government, defence organisations, defence industrial bases, critical infrastructure, and regulated operators. Capabilities include alert triage, investigation, threat intelligence enrichment, case management, defensive orchestration, and controlled incident response.

The product should not be positioned as an offensive cyber weapon or as an autonomous system that independently conducts operations against third-party systems. Its mission is defensive: protect owned or explicitly authorised environments, improve detection and response, preserve evidence, and keep consequential actions under independently enforced authority and human governance.

The commercial thesis is a shared platform with multiple deployment and assurance profiles—not two unrelated products and not one monolithic frontier model.

## 2. Product and market architecture

### Pillar A — Enterprise Cybersecurity and IT Governance

Target customers:
- Mid-market and enterprise IT/security teams.
- Managed security service providers and managed service providers.
- Regulated businesses and critical-infrastructure suppliers.
- Organisations seeking SaaS, identity, access, and AI-agent governance.

Initial workflows:
- SaaS/application, identity, entitlement, license, and owner inventory.
- Human, service, workload, and AI-agent identity governance.
- Access reviews, least-privilege recommendations, orphaned-account detection.
- Joiner/mover/leaver workflow orchestration.
- Security posture and compliance evidence collection.
- Approval-gated provisioning, deprovisioning, and access changes.

### Pillar B — Sovereign Security Operations and Defence

Target customers:
- Government cyber-security operations centres.
- Defence organisations and authorised defence suppliers.
- Critical infrastructure operators.
- National and regional SOCs, CERT/CSIRT teams, and regulated operators.
- Security service providers operating customer-authorised environments.

Initial workflows:
- Ingest and normalize alerts from authorised security products and telemetry sources.
- Enrich indicators and events using approved threat-intelligence sources.
- Deduplicate, correlate, prioritize, and explain alerts with traceable evidence.
- Assist analysts with investigation timelines, case summaries, and evidence handling.
- Coordinate deterministic playbooks and analyst handoffs.
- Recommend containment and remediation actions, initially in simulation/dry-run mode.
- Execute only narrowly scoped, explicitly authorised defensive actions with approvals, rollback/recovery plans, and immutable audit evidence.

Do not claim autonomous threat hunting, detection efficacy, or response performance until measured on representative, permissioned datasets and validated in customer environments.

## 3. Sovereignty is a deployment and control property

Sovereignty must be enforceable and demonstrable, not just a marketing label. Provide deployment profiles with explicit data-flow, operator, key-custody, model, update, and support boundaries.

### Profile 1 — Commercial managed cloud
- Tenant isolation and customer-configurable data residency.
- Approved model providers and regions only.
- Tenant-specific retention, deletion, encryption, and audit policies.
- No provider fallback that violates the tenant's residency or data-handling policy.

### Profile 2 — Customer-controlled private cloud / single tenant
- Dedicated customer-controlled environment and network boundaries.
- Customer-controlled key management and identity federation.
- Private model inference option; outbound connectivity disabled or allowlisted.
- Customer-controlled logs, retention, backups, and administrative access.
- Documented support access and break-glass procedures.

### Profile 3 — Sovereign on-premises / restricted-connectivity
- Deployable within customer-controlled infrastructure.
- Local inference using approved model weights and runtime; no mandatory public LLM dependency.
- No telemetry, prompts, documents, embeddings, or security events leave the boundary unless explicitly authorised.
- Signed offline update bundles, provenance verification, rollback, and vulnerability advisories.
- Customer-controlled trust anchors, certificates, secrets, encryption keys, and administrative identities.
- Optional disconnected operation with documented limitations for threat-intelligence freshness and updates.

### Profile 4 — Defence / high-assurance deployment
- Separate hardened release and configuration baseline.
- Explicit data classification and handling boundaries; no assumption that a commercial deployment is approved for classified information.
- Strict separation of development, test, staging, production, and mission environments.
- Least-privilege administration, dual control for sensitive operations, tamper-evident audit, evidence export, and controlled maintenance.
- Independent security assessment, supply-chain evidence, vulnerability management, incident response, disaster recovery, and customer-specific accreditation support.
- Classified or otherwise specially controlled workloads only after the relevant authority has approved the system, environment, personnel, suppliers, and operating procedures.

These profiles are target capabilities. None is represented as currently implemented or certified.

## 4. Sovereign model strategy

Adopt **sovereign-first, model-independent, frontier-model-enabled** architecture.

- Do not train a general frontier model from scratch as a prerequisite for product launch.
- Build and own the model gateway, policy engine, evaluation harness, agent runtime, enterprise context layer, tool contracts, workflow intelligence, and operational telemetry.
- Support customer-approved external frontier models, customer-owned model accounts, and self-hosted open-weight/specialist models through the same governed interface.
- Make local inference a first-class option for restricted environments.
- Fine-tune or adapt specialist models only where lawful data rights, provenance, tenant isolation, deletion, evaluation, and rollback are established.
- Maintain a model and dependency inventory: provider, model/version, weights provenance, license, region, data handling, software dependencies, evaluation status, and approved use cases.
- Never send restricted data to a provider or region not explicitly allowed by policy.
- Never silently fall back from a local or approved model to a public endpoint.
- Models and agents are untrusted decision-support components; they are not identity providers, policy authorities, or approval authorities.

Candidate specialist model tasks include alert classification, entity extraction, event clustering, malware-family or behaviour classification using authorised samples, log summarization, evidence retrieval, and structured report drafting. Every task needs a domain-specific evaluation set, calibrated abstention, and documented failure modes. Avoid treating generated conclusions as verified facts.

## 5. Shared AEGIS-PQ trust and execution foundation

The AEGIS-PQ layer is the differentiating control plane:

1. **Identity:** distinct human, agent, service, model-provider, connector, and resource identities.
2. **Authentication:** authenticated workload identity, short-lived credentials, governed trust roots, and explicit destination identity.
3. **Authorization:** independent policy evaluation for every tool/action; tenant, principal, purpose, resource, environment, and action constraints.
4. **Approval:** configurable human approval, dual control, separation of duties, emergency authority, and expiry.
5. **Execution:** typed connector contracts, side-effect classification, idempotency, outbox, fencing, retries, and reconciliation.
6. **Evidence:** tamper-evident audit, source provenance, model/tool/configuration versions, timestamps, approvals, and action outcomes.
7. **Crypto-agility:** inventory cryptographic dependencies, support migration planning, and validate approved post-quantum/hybrid mechanisms without claiming certification or universal quantum resistance.
8. **Fail-safe behaviour:** no model-created permissions, no silent trust downgrade, no unauthorised provider fallback, and no automatic repeat of ambiguous consequential actions.

For defensive response, define action tiers:
- Tier 0: read-only observation and evidence collection.
- Tier 1: recommendations and draft playbooks.
- Tier 2: reversible, low-impact actions with explicit customer policy and approval.
- Tier 3: high-impact containment or disruption actions requiring strong approval, dual control where appropriate, preconditions, rollback/recovery, and post-action verification.

No autonomous Tier 3 action in the initial product. Customer policy must be able to disable all write actions.

## 6. Product architecture

Shared services:
- Model/provider gateway and model registry.
- Agent identity registry and lifecycle.
- Policy decision and enforcement points.
- Typed connector SDK and connector catalogue.
- Deterministic workflow engine plus bounded agent orchestration.
- Tenant-aware evidence, case, and audit model.
- Permission-aware retrieval and enterprise context.
- Evaluation, red-team testing, observability, and release governance.
- PostgreSQL reference implementation and MySQL/InnoDB supported alternative for authoritative transactions; Qdrant, Milvus, and Elasticsearch remain optional derived search/retrieval systems, never authorization authorities.

Vertical applications:
- Enterprise SaaS and identity governance.
- AI-agent governance.
- AI SOC and incident investigation.
- Defensive response orchestration.
- Compliance and assurance evidence management.

Keep commercial multi-tenant control planes separate from sovereign/on-premises control planes where the threat model requires it. A shared codebase must not imply shared secrets, tenants, trust roots, or administrative planes.

## 7. Defence procurement and assurance strategy

Military and government procurement is jurisdiction-specific. A technically strong product is not automatically eligible for a defence contract. Procurement may require local incorporation or contracting partners, security clearances, personnel vetting, export-control compliance, data-localisation, supply-chain disclosures, facility/security accreditation, approved cryptography, independent testing, and customer-specific authorization to operate.

Therefore:
- Do not assume one country's compliance framework qualifies the product in another country.
- Maintain a jurisdiction-specific procurement and assurance matrix before pursuing a solicitation.
- Start with unclassified, clearly bounded defensive use cases and authorised defence-industrial or critical-infrastructure environments.
- Pursue subcontracting, pilot, integration, or supplier routes with established government/defence integrators where appropriate.
- Build evidence packs: system security plan, data-flow diagrams, threat model, secure-development lifecycle, SBOM, signed build provenance, vulnerability disclosure/patch process, penetration-test reports, incident response plan, business continuity/disaster recovery, access-control evidence, audit samples, and model-risk documentation.
- Map controls to the actual contract and applicable frameworks; do not advertise a certification before independent assessment and formal award.
- Treat classified processing as a separate programme requiring the relevant customer/government authorization, facilities, personnel, and approved environment.

For US federal/defence opportunities, monitor the applicable current CMMC/DFARS and NIST requirements at solicitation time. The official DoD CMMC page currently describes a change to Phase II implementation and continuing safeguarding obligations; requirements can change, so validate the live solicitation and official guidance rather than hard-coding a marketing claim. Other jurisdictions require their own procurement and assurance mappings.

## 8. Engineering roadmap and acceptance gates

### Phase 0 — Product boundary and threat model
- Approve product scope, customer-authorised defensive use, data classifications, trust boundaries, and prohibited autonomous actions.
- Create commercial, private-cloud, sovereign/on-premises, and defence deployment threat models.
- Define model/data-flow policy and operator access model.
- Output: reviewed architecture, abuse cases, and deployment profiles.

### Phase 1 — Shared control foundation
- Finish agent registry persistence and server-side permission enforcement.
- Implement model gateway/registry with allowlisted providers, residency policy, no silent fallback, budgets, and audit.
- Define connector SDK with read/write classification and side-effect metadata.
- Implement case/evidence schema and permission-aware retrieval.
- Output: integration tests proving tenant isolation, denied tool calls, policy enforcement, provider restrictions, and durable execution.

### Phase 2 — Commercial enterprise governance MVP
- Read-only SaaS, identity, entitlement, license, and agent inventory.
- Access-review evidence and explainable least-privilege recommendations.
- Simulated joiner/mover/leaver workflows.
- Customer pilot with measurable inventory coverage, review time, false positives, and analyst/admin effort.

### Phase 3 — AI SOC MVP
- Alert ingestion, enrichment, deduplication, triage, investigation summaries, and case management.
- Evaluate on permissioned historical cases with analyst-labelled outcomes.
- Measure precision/recall, false-positive rate, abstention, analyst override, time-to-triage, and evidence completeness.
- Begin in shadow mode; do not execute response actions in the first release.

### Phase 4 — Sovereign deployment
- Reproducible on-premises deployment, local model inference, offline update and rollback, customer-controlled keys, and verifiable egress controls.
- Test disconnected operation, update provenance, backup/restore, failover, and support access.
- Obtain independent security review before any high-assurance or defence-readiness claim.

### Phase 5 — Approval-gated defensive response
- Add a small allowlist of reversible actions with explicit preconditions and customer approval.
- Test duplicate events, ambiguous outcomes, stale credentials, partial failures, rollback, and audit completeness.
- Expand autonomy only after customer-specific operational acceptance and independent review.

### Phase 6 — Defence assurance and procurement
- Select target jurisdiction and procurement route.
- Complete applicable control mapping, supply-chain assurance, security assessment, and required certifications/authorizations.
- Establish a government/defence integrator and pilot strategy.
- Pursue only solicitations whose data classification, deployment, support, and authorization requirements can actually be met.

## 9. Initial success metrics

Commercial enterprise:
- Percentage of SaaS/apps and identities inventoried.
- Access-review completion time and stale entitlement reduction.
- Orphaned human, service, and AI-agent identities found.
- Time to complete joiner/mover/leaver workflows.
- Reduction in manual evidence-collection effort.

Security operations:
- Alert precision/recall and false-positive rate.
- Time to triage and time to produce an evidence-backed investigation.
- Analyst override and escalation rates.
- Evidence provenance/completeness.
- Response action success, rollback success, and policy-denial correctness.

Sovereign deployment:
- Percentage of inference and data processing kept inside the approved boundary.
- Verified egress policy conformance.
- Reproducible deployment and update verification.
- Recovery time and disconnected-operating capability.
- Independent assessment findings closed.

Defence readiness:
- Applicable control coverage with evidence.
- Open critical/high findings and remediation age.
- SBOM and build provenance coverage.
- Patch/vulnerability response performance.
- Customer-specific authorization and procurement milestones.

## 10. Explicit non-claims and open decisions

This strategy does not claim:
- Production readiness, certification, accreditation, or eligibility for any military contract.
- Classified-system authorization or suitability for classified data.
- Feature parity with Corma, Torq, or any other vendor.
- That AEGIS-PQ currently detects threats or autonomously responds in production.
- That current PQC experiments constitute a certified or production-approved cryptographic product.
- That a self-hosted model is automatically secure, sovereign, accurate, or lawful.

Still open:
- First target country/jurisdiction and procurement channel.
- First commercial customer segment and design partner.
- Initial SIEM/EDR/IAM/cloud/SaaS connector priorities.
- Model runtime, approved model catalogue, hardware, and local inference sizing.
- Deployment packaging and supported infrastructure.
- Applicable assurance framework and independent assessment partner.
- Security response action catalogue and customer approval policy.

## 11. Strategic positioning

**AEGIS-PQ: Sovereign AI Cybersecurity and Enterprise Governance.**

A model-independent platform that helps organisations understand their digital estate, govern human and AI identities, investigate security events, and coordinate authorised defensive actions—on customer-controlled infrastructure and under independently enforced security authority.

The durable differentiation is not a claim to own the world's largest model. It is sovereign deployment, deep enterprise/security workflows, governed context, specialist agents, trustworthy connectors, verifiable execution, cryptographic agility, and evidence customers can inspect.

**Recommended wedge:** win commercial trust first with read-only enterprise identity/SaaS governance and AI SOC investigation; prove secure execution and sovereign deployment; then pursue jurisdiction-specific government and defence opportunities with independent assurance and established procurement partners.
