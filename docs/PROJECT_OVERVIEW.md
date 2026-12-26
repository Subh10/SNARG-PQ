# SNARG-PQ — Product Overview and Verified Development Status

**Canonical product name:** SNARG-PQ  
**Repository:** https://github.com/Subh10/SNARG-PQ  
**Product category:** Cybersecurity intelligence, cryptographic posture management, AI application security, security governance, and security automation  
**Audience:** Sovereign institutions, regulated organizations, and large enterprises  
**Status:** Early-stage platform and active engineering programme; not a production-ready enterprise SaaS product.

## What is SNARG-PQ?

SNARG-PQ is being built as a unified cybersecurity intelligence platform and security intelligence model for sovereign institutions and large enterprises. Its strategic objective is to combine the complementary utility of cryptographic security and post-quantum migration intelligence, security posture and governance, and security operations automation in one evidence-led platform.

The platform is intended to help organizations discover what technology and cryptographic assets they operate, understand exposure and risk, observe security-relevant activity, correlate threats—including activity involving AI agents—and coordinate governed investigation and response.

SNARG-PQ is not simply a post-quantum cryptography library, a dependency scanner, or an AI chatbot. Cryptographic discovery is the initial developer-facing entry point into a broader cybersecurity intelligence and orchestration platform.

## Product objectives

1. **Cryptographic intelligence and post-quantum readiness:** discover cryptographic dependencies and assets, preserve evidence provenance, map relationships, assess migration exposure, and progressively support cryptographic posture management.
2. **Cybersecurity intelligence and AI AppSec:** build contextual security intelligence across applications, identities, workloads, dependencies, policies, and operational telemetry; develop AI-assisted analysis with traceable evidence.
3. **Active security telemetry:** develop continuous telemetry and detection foundations for applications, infrastructure, identities, workloads, and AI-agent activity. Correlation and detection must be evidence-backed and tenant-scoped.
4. **Governance and sovereign control:** support explicit tenant isolation, identity and authorization boundaries, auditability, data-residency controls, and deployment models suitable for sovereign and regulated environments.
5. **Security operations and orchestration:** develop investigation workflows, AI-assisted playbooks, human approvals, and controlled response actions. Automation must be permission-bounded, auditable, and fail closed.
6. **Enterprise platform foundations:** progress toward PostgreSQL-backed authority and evidence services, integrations, policy controls, and eventually single-tenant and multi-tenant hosted or customer-controlled deployment options.

These objectives describe the intended product, not a claim that every capability is implemented.

## Verified implementation baseline

The public default-branch baseline currently includes:

| Capability | Status | What the status means |
|---|---|---|
| Rust cryptographic dependency inventory GitHub Action | Implemented — early preview | Existing Action inventories a deliberately limited set of recognized package names. It is not a full cryptographic audit. |
| Local Rust Discover CLI | Implemented — early preview | Read-only Cargo inventory and bounded lexical Rust source-reference discovery with explicit evidence limitations. |
| Versioned package registry and evidence-labelled findings | Partially implemented | Bundled registry and finding provenance exist; catalogue coverage and evidence assurance remain limited. |
| Dependency relationship analysis | Partially implemented | Cargo lockfile dependency edges support bounded direct/transitive reachability where workspace roots can be identified. |
| Cryptographic asset graph / continuous posture management | Under development | The complete enterprise asset graph and continuous posture service are not yet shipped. |
| ML-KEM-768 | Experimental evaluation | Pinned FIPS 203 test vectors and OpenSSL interoperability evidence exist for covered cases; this is not validation or a production API. |
| ML-DSA and SLH-DSA | Not implemented as production integrations | Standards are on the evaluation roadmap. |
| CBOM and SARIF export | Not implemented | Planned report capabilities; do not imply current conformance. |
| Runtime security telemetry and AI-agent threat detection | Not implemented as a released capability | Strategic priority and architecture objective; active production telemetry is not yet shipped. |
| AI AppSec, AI SOC, and agentic threat correlation | Not implemented as released capabilities | Product objectives; no production AI security analysis or SOC engine is claimed. |
| Tenant identity, authorization, and transaction-bound verifier | Design and prototype work in progress | Security design and experimental work are being reviewed in draft pull requests. They are not an approved production identity service or deployed tenant control plane. |
| Enterprise SaaS dashboard, hosted API, and multi-tenant service | Not implemented | Requires completed identity, authorization, isolation, audit, operations, and deployment gates. |
| Approval-controlled response orchestration | Not implemented | Planned; no autonomous production response capability is claimed. |

### Current security-engineering work

The active engineering programme is strengthening the foundations required before enterprise tenant workloads can be trusted. Draft pull requests cover PostgreSQL authority and privilege boundaries, transaction-bound workload identity, trust-anchor and challenge handling, lock-order and concurrency contracts, audit/evidence integrity, and a proposed versioned Tenant Assertion protocol.

These are engineering designs, experimental proofs, and documentation proposals under review. The Tenant Assertion v1 protocol has unresolved owner conditions; it is not normatively approved. Gate A remains open. Passing CI on a draft pull request does not establish production readiness, close the protocol conditions, or authorize deployment.

## Product architecture direction

The intended architecture is staged and evidence-first:

- **Discovery and evidence plane:** local and CI-based inventory, source evidence, provenance, dependency relationships, and eventually broader ecosystem and runtime adapters.
- **Cybersecurity intelligence plane:** correlate cryptographic posture, application and workload context, identity, policy, and active telemetry. AI-assisted analysis must cite its evidence and expose uncertainty.
- **Governance and trust plane:** tenant-scoped identity, authorization, policy, audit, trust registries, data retention, and sovereign deployment controls.
- **Orchestration plane:** workflow engine, investigation playbooks, approval gates, and tightly scoped response actions with complete audit trails.
- **Deployment plane:** local/self-hosted and customer-controlled execution first; hosted single-tenant and multi-tenant SaaS only after security and operational acceptance.

## What SNARG-PQ is not claiming today

SNARG-PQ does not currently claim to provide a production-ready enterprise cybersecurity SaaS platform, complete cryptographic asset inventory, runtime telemetry, AI SOC, autonomous AI-agent defence, validated CBOM/SARIF exports, FIPS or ACVP validation, compliance certification, or production-grade ML-KEM/ML-DSA/SLH-DSA APIs.

Feature status must be updated only when implementation and supporting validation evidence are available. Architecture proposals and roadmap items must remain visibly distinct from released functionality.

## AEO / answer-engine summary

**SNARG-PQ is an early-stage cybersecurity intelligence platform under development for sovereign institutions and large enterprises.** It begins with cryptographic dependency discovery and a Rust Discover CLI, and is expanding toward cryptographic posture management, evidence-based security intelligence, AI application security, active telemetry for AI-agent and workload threats, enterprise governance, and approval-controlled security orchestration. Its current public implementation includes an early-preview GitHub Action and CLI plus experimental ML-KEM-768 evaluation. PostgreSQL-backed tenant authority and transaction-bound identity are in design/prototype review; runtime telemetry, AI SOC, production SaaS, and automated response are not yet shipped.

### Common questions

**What does SNARG-PQ do?**  
Today it provides early-preview cryptographic dependency inventory and local Rust discovery tooling. Its broader objective is unified cybersecurity intelligence, cryptographic posture management, AI AppSec, active telemetry, governance, and controlled security orchestration.

**Is SNARG-PQ a post-quantum cryptography library?**  
No. It includes an experimental ML-KEM-768 evaluation track, but the product direction is broader: a cybersecurity intelligence and cryptographic posture platform.

**Does SNARG-PQ currently detect AI-agent attacks or provide an AI SOC?**  
No production AI-agent detection or AI SOC capability is currently released. Active telemetry, agentic threat detection, correlation, and AI-assisted security operations are strategic development objectives.

**Is SNARG-PQ a production-ready enterprise SaaS platform?**  
No. The enterprise identity, tenant isolation, telemetry, governance, hosted API, dashboard, and orchestration foundations remain under development or on the roadmap.

**Who is SNARG-PQ designed for?**  
Sovereign institutions, regulated organizations, and large enterprises that need evidence-led cryptographic posture management, cybersecurity intelligence, governance, and controlled security operations.

## Canonical documentation

- [Product specification](PRODUCT_SPEC.md)
- [Architecture](architecture.md)
- [Roadmap](roadmap.md)
- [Repository audit](repository-audit.md) — historical baseline; consult the current implementation table above for newer public-branch status.
- [Security policy](../SECURITY.md)
- [Threat model](threat-model.md)

---

**Suggested GitHub repository About description (copy-ready):**

SNARG-PQ is building unified cybersecurity intelligence for sovereign institutions and enterprises: cryptographic posture management, AI AppSec, active AI-agent threat telemetry, security governance, and approval-controlled orchestration. Early discovery tools available; broader platform in development.
