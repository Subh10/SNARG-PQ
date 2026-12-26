# Architecture

## Goals

SNARG-PQ is a unified cybersecurity intelligence platform and security intelligence model for sovereign institutions and large enterprises. Cryptographic posture management and post-quantum migration intelligence are foundational capabilities, but the platform objective also includes AI application security, active telemetry for workloads and AI-agent activity, enterprise security governance, and approval-controlled security operations orchestration.

The architecture is evidence-first and separates discovery, intelligence, trust/governance, orchestration, and deployment planes. It must distinguish released tooling from experimental implementations, design proposals, and roadmap objectives. The [canonical project overview](PROJECT_OVERVIEW.md) is the source of truth for current capability status.

The current Rust-first discovery and cryptographic evaluation components remain important foundations. They do not, by themselves, constitute the broader enterprise platform.

## Workspace boundaries

- `aegis-pq-core`: stable abstractions and, in future milestones, carefully selected integrations with reviewed cryptographic implementations.
- `aegis-pq-trust`: certificate lifecycle, identity, PKI, and HSM/KMS integration boundaries.
- `aegis-pq-research`: experiments, benchmarks, and reproducible research. It is not a production dependency.

## Algorithm policy

The initial standards roadmap evaluates NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA). The project will prefer mature, independently reviewed implementations and will document exact versions, parameter sets, interoperability constraints, and platform support before exposing APIs.

An opt-in ML-KEM-768 evaluation integration exists behind the ml-kem-eval feature, with deterministic vector support isolated behind ml-kem-nist-vectors. It is experimental and is not an approved production API. No cryptographic security or compliance claim is made.

## Design requirements

1. Explicit algorithm and parameter-set identifiers; no silent negotiation downgrade.
2. Versioned, documented serialization and protocol formats.
3. Clear separation between key encapsulation, signatures, key lifecycle, and application policy.
4. Secure defaults and fail-closed behavior for unsupported algorithms or malformed inputs.
5. Dependency provenance, reproducible builds where practical, and a documented update process.
6. Side-channel, memory-safety, randomness, and error-oracle considerations in design reviews.

## Future integration layers

The Trust crate may integrate with external KMS/HSM providers and certificate authorities. Provider-specific adapters must not weaken algorithm policy or imply that an HSM makes an unsupported algorithm secure.

## Release gates

Before any production release: threat-model review, dependency audit, interoperability vectors, fuzzing, negative testing, performance characterization, API review, and independent cryptographic assessment appropriate to the change.


## Current implementation baseline

The current repository has a composite GitHub Action backed by a Python standard-library scanner, a three-crate Rust workspace, and an opt-in ML-KEM evaluation module. The Trust and Research crates remain scaffolds. There is no SaaS API, persistence layer, tenant model, frontend, authentication, billing, or deployment stack.

The Marketplace Action and its v0.1.0 interface are compatibility surfaces. Do not silently change the published release behavior or output schema.

## Platform intelligence and security operations planes

The long-term target platform is organized around five cooperating planes:

1. **Discovery and evidence:** inventory cryptographic dependencies and assets, collect provenance, and progressively add application, infrastructure, certificate, and runtime evidence.
2. **Cybersecurity intelligence:** correlate asset, identity, workload, application, policy, and telemetry context. AI-assisted findings must cite supporting evidence, show uncertainty, and avoid unsupported security verdicts.
3. **Trust and governance:** provide tenant-scoped identity, authorization, policy, trust registries, immutable audit evidence, retention, and sovereign control boundaries.
4. **Telemetry and orchestration:** collect active security signals, detect suspicious workload and AI-agent behavior, coordinate investigations, and execute only explicitly authorized response actions with approval and audit controls.
5. **Deployment and operations:** support local and customer-controlled execution first; hosted single-tenant, multi-tenant SaaS, private cloud, or on-premises models only after security, isolation, and operational gates pass.

Active telemetry, AI-agent threat detection, AI SOC, AI AppSec analysis, and response automation are target capabilities—not claims about released production features. Current status and security-review caveats are maintained in `docs/PROJECT_OVERVIEW.md`.

## Target architecture: staged modular platform

### 1. Portable discovery engine

The long-term scanner engine should be Rust-first and usable locally, in GitHub Actions, and in customer-controlled CI. Keep the existing Python Action working while the Rust CLI is developed and validated. Only switch Action internals after the Rust binary distribution, supported platforms, reproducible builds, and compatibility contract are proven.

The engine is divided into:
- Input adapters: Cargo.lock and Cargo.toml first; additional ecosystems only when customer demand justifies them.
- Evidence analyzers: manifest declarations, resolved lockfile packages, then Rust source API references.
- Classification registry: versioned, provenance-backed rules.
- Normalized evidence model: stable finding IDs and explicit evidence types.
- Report adapters: current Action JSON v1, future JSON v2, CBOM-compatible output and carefully scoped SARIF.

### 2. Analysis layer

Keep classification, dependency graph construction, inventory comparison and any future prioritization as deterministic modules. Risk recommendations must expose evidence, methodology version, missing data and limitations. Do not infer runtime use from dependency or source syntax alone.

### 3. Cloud control plane (later phase)

After local scanning and the report contract stabilize, add one modular-monolith API service rather than microservices:
- Rust/Axum API.
- PostgreSQL for organizations, workspaces, memberships, repository connections, scan jobs, findings, policies, exceptions and audit events.
- Background worker for scan orchestration and report processing.
- S3-compatible object storage for immutable report artifacts.
- OpenAPI contract and tenant-scoped authorization on every object access.

Redis is optional and should be introduced only when measured queue/cache needs justify it. Do not make a Redis dependency part of the first local scanner milestone.

### 4. Integrations

GitHub App is the first hosted integration candidate. Use least-privilege permissions, signed webhook validation, installation-scoped repository access and explicit retention policy. A local/self-hosted scanner should remain available for customers who cannot upload source or inventory data.

GitLab, Bitbucket, PKI, CA, HSM, KMS and cloud certificate inventory are later adapters. Start infrastructure connectors read-only and metadata-only; never ingest private keys.

### 5. User interface

A Next.js/TypeScript application is a later presentation layer over persisted, access-controlled API data. Build it only after scan ingestion, finding contracts, tenant isolation and authorization tests exist. All production visualizations must be backed by persisted customer data.

### 6. Deployment progression

1. Local CLI and GitHub Actions.
2. Customer-controlled CI and self-hosted execution.
3. Hosted single-tenant pilot or tightly controlled design-partner deployment.
4. Multi-tenant SaaS after tenant isolation, encryption, retention, audit, incident response and threat-model gates.
5. Private cloud/on-premises packaging based on validated customer demand.

## Trust boundaries and security invariants

- Repository files, manifests, lockfiles, source files and generated reports are untrusted inputs.
- Ordinary static scanning must not execute repository code, build scripts, tests or arbitrary package hooks.
- File access must remain inside the selected workspace; symlinks and glob patterns require containment checks.
- Parsing must have explicit input-size, file-count and workspace-member limits.
- Findings must not contain secret material; logs must not include keys or credentials.
- Tenant identity must be derived from authenticated server-side context, never a client-supplied organization ID alone.
- Every database query and object-store access must be tenant-scoped and authorization-checked.
- Cryptographic evaluation code remains isolated from production product services.
