# SNARG-PQ Architecture

## Goals

SNARG-PQ's objective is a unified platform with the combined strategic utility of SandboxAQ, Corma and Torq, designed from the ground up for sovereign institutions and large enterprises. The architecture unifies active telemetry and agentic-threat defense, AI-assisted AppSec, enterprise asset/security governance, approval-controlled automation, and cryptographic/PQC intelligence. These are strategic reference categories, not claims of current vendor feature parity.

The architecture is evidence-first and sovereignty-aware: tenant isolation, verified identity, data residency and control, deployment options, auditability, key custody, operational resilience and accountable human approval are foundational requirements. Production-intended service boundaries remain separate from experimental research, and every capability must pass explicit security and operational release gates.

The target operating loop is continuous observation, event normalization, behavioral correlation, evidence-linked investigation, policy decision, guarded response and durable audit. This is a target architecture; the currently released repository does not yet implement the complete loop.

## Workspace boundaries

- `aegis-pq-core`: cryptographic inventory, evidence and carefully scoped algorithm-evaluation foundations; do not infer production cryptographic API status from the crate name.
- `aegis-pq-trust`: trust, workload identity and future PKI/HSM/KMS integration boundaries; production provider integrations require separate validation.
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

The released main-branch baseline includes a composite GitHub Action backed by a Python standard-library scanner, a read-only Rust Discover CLI, a three-crate Rust workspace and an opt-in ML-KEM evaluation module. The Trust and Research crates remain limited foundations. Broader platform work—including tenant control-plane, security-event, orchestration and provider-governance tracks—must be assessed at their exact open-PR heads and is not automatically part of main or a production deployment.

The Marketplace Action and its v0.1.0 interface are compatibility surfaces. Do not silently change the published release behavior or output schema.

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
