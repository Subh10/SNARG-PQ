# SNARG-PQ Product North Star

## Canonical objective

> Build a unified platform and Cybersecurity Intelligence Model with the combined strategic utility of SandboxAQ, Corma, and Torq, designed from the ground up for both sovereign institutions and large enterprises.

This statement defines the product direction and architecture acceptance criterion. It does not imply feature parity with those products or that every capability below is implemented today.

## Unified capability model

1. **Cryptographic intelligence and post-quantum readiness** — discover cryptographic assets and dependencies, establish evidence-backed posture, prioritize migration, and track remediation.
2. **AI application security and security governance** — assess AI applications, agents, models, tools, data flows and provider integrations; apply policy, identity, risk and audit controls.
3. **Active security telemetry** — ingest authenticated security events and operational signals from applications, agents, infrastructure and integrations through durable, observable pipelines.
4. **Behavioral detection and investigation** — correlate telemetry, identify suspicious behavior, preserve evidence, and support analyst-led investigation and incident management.
5. **Security orchestration and response** — coordinate integrations and playbooks with approvals, pre-execution authorization, idempotency, audit evidence and bounded execution.
6. **Sovereign enterprise operating model** — support self-hosted and controlled-cloud deployment patterns, strong tenant isolation, customer-controlled keys/secrets, data residency, and enterprise governance.

## Architectural principles

- **One intelligence model:** normalize assets, identities, policies, telemetry, findings, cases, evidence and response actions into linked, auditable domain objects.
- **Evidence before conclusions:** distinguish observed facts, inferred risk, model-generated hypotheses and independently verified claims.
- **Telemetry is foundational:** detection and investigation must be driven by authenticated, durable and attributable signals—not only periodic scans.
- **Human authority over response:** keep external side effects disabled by default; require explicit policy and approval before execution. Support dry-run and read-only modes.
- **Sovereignty by design:** make tenant boundaries, data locality, encryption/key ownership, deployment topology and administrative control explicit architecture concerns.
- **Open and replaceable infrastructure:** prefer interoperable standards and self-hostable components; avoid unnecessary provider lock-in.
- **Security and reliability gates:** treat CI, integration tests, operational health, threat modelling, independent review and live-environment acceptance as separate evidence gates.

## Implementation-status discipline

The product vision and the current codebase must never be conflated. The README and `docs/implementation-status.json` remain authoritative for shipped capability status. In particular:

- Rust dependency inventory and the early-preview Discover CLI are the currently usable entry points.
- Experimental cryptographic evaluation is not a production cryptographic API or certification.
- AI AppSec, complete cryptographic posture management, production AI intelligence, enterprise SaaS, and supported multi-tenancy must not be advertised as generally available unless their acceptance gates are met.
- Telemetry, detection, investigation, OpenBao-backed evidence protection and orchestration foundations in development branches are not equivalent to a deployed, operational production service.
- Kubernetes manifests and CI checks are not proof of live-cluster acceptance. Live deployment validation remains a separate release gate.

## Product acceptance test

A proposed milestone advances the north star only when it strengthens at least one of the six capability areas while preserving the shared intelligence model, evidence provenance, sovereign deployment constraints, tenant isolation and safe-by-default execution boundaries. Each milestone must state what is implemented, what tests passed, what remains unverified, and what is still roadmap work.
