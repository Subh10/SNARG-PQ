# SNARG-PQ architecture

## Product objective

SNARG-PQ's canonical objective is to build a unified platform and Cybersecurity Intelligence Model with the combined strategic utility of SandboxAQ, Corma, and Torq, designed from the ground up for both sovereign institutions and large enterprises. The architecture unifies cryptographic posture intelligence, AI application security, active telemetry, behavioral detection, investigation, security governance, and approval-controlled orchestration.

This is a staged product direction, not a statement that the complete platform exists today. The current implementation baseline and feature maturity are maintained in [implementation-status.md](implementation-status.md) and the machine-readable [implementation-status.json](implementation-status.json). The status registry takes precedence over aspirational architecture sections.

The north star is an architectural direction, not a feature-parity or production-readiness claim. Current implementation maturity is governed by the implementation-status registry and milestone-specific validation evidence.

## Current architecture boundary

The usable product entry points are:
- A GitHub Action for Rust cryptographic dependency inventory.
- An early-preview, read-only Rust Discover CLI.
- An opt-in experimental ML-KEM-768 evaluation track.

The source scanner is an early lexical scanner. It is not a complete Rust parser, call-graph engine, data-flow analyzer, or runtime sensor. The asset graph is under development, and evidence provenance is only partially implemented. CBOM, SARIF, AI-powered analysis, a SaaS dashboard/API, and supported multi-tenant SaaS are not implemented.

## Rust workspace boundaries

- `snarg-pq-core`: Cargo dependency inventory, Discover CLI, evidence model, lexical source discovery, and isolated experimental ML-KEM evaluation.
- `snarg-pq-trust`: intended trust, identity, certificate lifecycle, PKI, and KMS/HSM integration boundary. Current state is foundation/scaffold, not a complete integration product.
- `snarg-pq-research`: isolated experiments, benchmarks, and reproducible research. It is not a production dependency.

The crate directory names and Cargo package identifiers use the SNARG-PQ identity. Do not reintroduce the retired SNARG-PQ product name in new source paths, package names, docs, or examples.

## Cryptographic algorithm policy

The standards roadmap tracks:
- ML-KEM (FIPS 203) for key encapsulation.
- ML-DSA (FIPS 204) for digital signatures.
- SLH-DSA (FIPS 205) for hash-based digital signatures.

Only ML-KEM-768 has an experimental, feature-gated evaluation integration. ML-DSA and SLH-DSA integrations are not implemented. Registry recognition or documentation of a standard is not implementation evidence.

The ML-KEM evaluation and pinned vectors do not constitute ACVP validation, FIPS 140 validation, side-channel assessment, independent security review, or production certification. No production cryptographic API is claimed.

## Discovery and evidence pipeline

The intended staged pipeline is:

1. **Inputs:** Cargo.lock and Cargo.toml, with bounded workspace discovery.
2. **Dependency inventory:** exact package-name registry and explicit unknown/unclassified handling.
3. **Source evidence:** early lexical recognition of selected Rust crate-root syntax, with file/line references.
4. **Asset relationships:** dependency graph and typed relationships, currently under development.
5. **Evidence provenance:** registry rule identifiers/source references and location evidence for supported findings; coverage remains partial.
6. **Reports:** current inventory JSON and Markdown summary. CBOM and SARIF exporters are not implemented.

Dependency presence and lexical source matches do not prove runtime use, algorithm activation, key size, protocol configuration, or quantum safety. Future analyzers must preserve distinct evidence types and their limitations.

## Governance and automation direction

The target platform may add cryptographic ownership, policy, exceptions, approvals, audit trails, continuous posture assessment, AI-assisted AppSec analysis, and security workflow orchestration. Current governance capability is foundation only. Do not describe roadmap concepts as available user-facing functionality.

Any future automation must be authorization-aware and approval-controlled. External side effects must remain disabled by default until identity, scoped permissions, policy evaluation, approval, audit, rollback, and safety controls are implemented and independently validated.

## Hosted platform direction

A hosted control plane is a future phase, not a current product capability. Candidate architecture:
- Rust/Axum API with a versioned OpenAPI contract.
- PostgreSQL for organizations, workspaces, memberships, repository connections, scan jobs, findings, policies, exceptions, and audit events.
- Background workers for scan orchestration and report processing.
- S3-compatible storage for report artifacts.
- Tenant-scoped authorization and audit at every object boundary.

A SaaS dashboard/API and supported multi-tenant architecture are not implemented. Experimental work or unmerged pull requests must not be represented as deployed SaaS capabilities. A hosted multi-tenant release requires verified tenant isolation, authentication, authorization, encryption, retention controls, audit, incident response, threat modelling, and operational acceptance.

## Integration and deployment principles

- Keep local and customer-controlled scanning available for environments that cannot upload source or inventory data.
- Start infrastructure connectors read-only and metadata-only; never ingest private keys.
- Preserve compatibility of the published GitHub Action v0.1.0 interface; introduce breaking report changes additively and with versioning.
- Do not build a production UI on fabricated data.
- Keep deployment and hosted service claims aligned with verified operational evidence.

## Security invariants

1. Repository files, manifests, lockfiles, source files, and generated reports are untrusted inputs.
2. Static scanning must not execute repository code, build scripts, tests, or arbitrary package hooks.
3. File access must remain inside the selected workspace; symlinks and workspace patterns require containment checks.
4. Parsing and discovery must have explicit size, file-count, and workspace-member limits.
5. Findings must not contain secret material; logs must not include keys or credentials.
6. Tenant identity, when a hosted service exists, must derive from authenticated server-side context, never a client-supplied tenant ID alone.
7. Every database query and object-store access must be tenant-scoped and authorization-checked.
8. Experimental cryptographic evaluation code remains isolated from production product services.

## Release gates

Before any production cryptographic service or hosted enterprise release: threat-model review, dependency audit, interoperability vectors, fuzzing, negative testing, performance characterization, API review, deployment validation, operational runbooks, and independent cryptographic/security assessment appropriate to the change.
