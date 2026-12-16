# AEGIS-PQ Frontier Defensive Intelligence Roadmap

**Status:** Strategic architecture and research roadmap; proposed, not implemented.
**Scope:** Defensive cybersecurity intelligence for enterprise and sovereign deployments.
**Relationship:** Builds on the tenant control plane, SaaS/application inventory, cryptographic inventory, evidence/audit, policy/authority and workflow foundations.

## 1. Product thesis

AEGIS-PQ should evolve toward a defensive cybersecurity intelligence platform that helps security teams understand their environments, detect and investigate threats, explain risk with traceable evidence, and coordinate safe responses.

The ambition is to support specialized defensive models over time. AEGIS-PQ must not equate an LLM connected to security tools with a frontier cybersecurity model. A credible model capability requires domain-specific data rights, reproducible evaluations, measurable task performance, adversarial robustness, operational safety and independent scrutiny.

The initial product should use approved external models through a provider-neutral gateway. This avoids making foundation-model training a prerequisite for delivering useful security workflows. Specialized model research is a later investment decision, gated by evidence of a defensible advantage.

## 2. Capability architecture

### A. Enterprise security context
Build a permissioned, tenant-isolated context layer that can connect:
- SaaS applications, connector installations, users, groups, entitlements and ownership.
- Cloud accounts, workloads, hosts, network assets and service identities.
- Security events, alerts, vulnerabilities, incidents, cases and response history.
- Cryptographic assets, certificates, algorithms, protocols, dependencies and migration status.
- Human, service, workload and AI-agent identities, their authority and observed actions.

Every fact must carry tenant, source, source identifier, event/observation time, ingestion time, parser/connector version, freshness, confidence and provenance where applicable. Distinguish directly observed facts from inferred relationships and model-generated hypotheses. Never silently merge ambiguous identities or assets.

### B. Defensive intelligence services
Implement narrow, measurable tasks before attempting a general autonomous cyber agent:
1. Alert classification and prioritization.
2. Evidence-grounded incident summaries with source references.
3. Timeline reconstruction and entity/relationship correlation.
4. Investigation-plan suggestions and read-only evidence gathering.
5. Attack-path and control-gap hypotheses with explicit uncertainty.
6. Remediation recommendations mapped to policy and asset ownership.
7. Post-incident explanation and lessons learned from verified outcomes.

Every result should identify evidence used, evidence missing, assumptions, confidence/calibration and model/provider/prompt/tool versions. Unsupported claims must be marked as hypotheses, not facts.

### C. Model and inference layer
- Provide a model registry and provider-neutral gateway with explicit capability, version and deployment metadata.
- Enforce tenant, data-classification, region, retention, training-use and customer contract policy before sending context to a provider.
- Use retrieval only after authorization filtering; re-check authorization on retrieved evidence and tool results.
- Support structured outputs, bounded context, citations to evidence IDs, timeout/budget controls and safe abstention.
- Keep model routing separate from identity, authorization and policy decisions.
- Permit private-cloud, customer-managed and sovereign model endpoints only after packaging, key management, update and operational controls are validated.
- Record inference provenance without logging secrets or unnecessary sensitive payloads.

### D. Evaluation and assurance
Create versioned, reproducible task suites with customer-approved or synthetic test data. At minimum measure:
- Detection precision, recall and false-positive rate by threat class.
- Triage prioritization quality and analyst override rate.
- Evidence citation correctness and unsupported-claim rate.
- Investigation completeness and time-to-triage against a defined baseline.
- Calibration, uncertainty quality and abstention on insufficient evidence.
- Tool-call correctness, policy-denial compliance and action safety.
- Robustness to prompt injection, poisoned events, malformed telemetry, retrieval manipulation and cross-tenant attacks.
- Regression across model, prompt, parser, connector and dataset versions.

Use held-out test sets and disclose dataset scope, class balance and limitations. Compare approved general models and deterministic baselines before claiming a specialized model advantage. Do not optimize a single aggregate score while hiding critical failure modes.

### E. Learning and specialized models
Progression:
1. Establish baseline performance using deterministic rules and approved general models.
2. Gather analyst feedback only where customers have authorized the purpose and data use.
3. Curate de-identified or synthetic training/evaluation data with documented rights, lineage, retention and deletion.
4. Test retrieval, classifiers, rerankers and small task-specific models before expensive foundation-model training.
5. Consider fine-tuning or training a specialized defensive model only when benchmark evidence demonstrates a material, repeatable improvement and compute/maintenance costs are justified.
6. Red-team each candidate and preserve rollback, model-card, dataset-card and release approval records.

Customer data is excluded from training by default. No cross-customer pooling or model training without explicit contractual permission, purpose limitation and appropriate privacy/security controls. Training data must not contain secrets, credentials or unreviewed personal data.

### F. Agentic operations and authority
- Begin with read-only investigation tools and analyst-confirmed recommendations.
- Define every tool with typed input/output, required scopes, tenant/resource constraints, side-effect class, timeout, budget, idempotency and audit requirements.
- Treat all external telemetry, documents, tickets, logs and tool results as untrusted; test prompt injection and data exfiltration paths.
- Models may propose actions but cannot create permissions, approve their own actions or bypass policy.
- Route consequential actions through AEGIS-PQ's independent authority, approval and durable execution layers.
- Require post-action verification, reconciliation, kill switches and safe-stop behavior.
- Start autonomous execution only for narrow, reversible, low-impact actions with explicit customer policy and measured reliability.

## 3. Delivery sequence and gates

| Stage | Deliverable | Exit evidence |
|---|---|---|
| 0. Data contracts | Canonical security event/evidence envelope and provenance model | Schema tests, versioning and source validation |
| 1. Context foundation | Tenant-safe asset, identity, app and crypto context | Cross-tenant negative tests; freshness and provenance checks |
| 2. Model gateway | Approved provider routing, policy checks and structured output | Provider-policy tests, data egress controls, audit and failure behavior |
| 3. Evaluation harness | Versioned datasets, baselines and adversarial tests | Reproducible scores and held-out evaluation |
| 4. Defensive assistants | Triage, evidence summary, timelines and investigation plans | Analyst-reviewed task metrics and evidence citation correctness |
| 5. Guarded agents | Read-only investigations and approval-bound response | Tool-scope tests, approval enforcement and verified execution |
| 6. Specialized models | Task models or fine-tuned defensive models where justified | Material benchmark improvement, rights review, red-team and rollback |
| 7. Sovereign deployment | Customer-controlled/private deployment and model operations | Reproducible offline install, key/update controls and customer acceptance |

This is a dependency-ordered strategy, not a promise of a fixed PR count or calendar date. Stages may overlap only when their dependencies and security gates are satisfied.

## 4. Initial product wedge

The first useful wedge should be evidence-grounded SOC triage and investigation:
- Ingest a deliberately small set of customer-approved alert sources.
- Correlate alerts with authorized identity, SaaS, asset and cryptographic context.
- Produce a traceable incident brief: what happened, which evidence supports it, what is unknown and what to investigate next.
- Let analysts accept, correct or reject recommendations.
- Record verified outcomes for evaluation, not automatic training.

This wedge creates measurable customer value and the evaluation data needed to decide whether specialized models are warranted.

## 5. Non-goals and claim discipline

Do not claim:
- That AEGIS-PQ currently has a frontier cybersecurity model.
- That a model is superior to general frontier models without reproducible, independently scrutinized benchmark evidence.
- Autonomous defensive capability when workflows are still advisory or manually approved.
- Detection coverage for telemetry sources or threat classes not tested.
- Sovereign or air-gapped readiness without deployment and operational validation.
- Customer-data training, cross-customer learning or data reuse without explicit rights and controls.

Use precise release language: model-ready architecture, AI-assisted investigation, evaluated defensive task model, or specialized defensive model—only when each description is true.

## 6. First implementation backlog

After the current control-plane and SaaS inventory foundations:
1. Define canonical security event and evidence schemas with provenance and tenant scope.
2. Add source/connector installation health and bounded ingestion contracts.
3. Add normalized asset and identity references without speculative entity merging.
4. Add an evidence store with retention, access checks and immutable provenance references.
5. Add read-only case context assembly with authorization enforced before retrieval.
6. Add model gateway contracts and one approved provider adapter.
7. Add a small held-out evaluation corpus and deterministic baseline.
8. Implement evidence-cited incident summaries and triage recommendations.
9. Add prompt-injection, poisoned-input, tenant-isolation and data-egress tests.
10. Add analyst feedback capture with explicit purpose and data-use controls.

The first implementation PRs should establish schemas and contracts, not claim an AI model or autonomous SOC is complete.
