# Roadmap

## v0.1.0 — Foundation

- [x] Establish Rust workspace and crate boundaries.
- [x] Document project scope, preliminary threat model, and security policy.
- [x] Add CI and baseline formatting, lint, and test checks.
- [ ] Add dependency and license review automation.

## v0.2.0 — Standards-based integration evaluation

- [x] Add opt-in RustCrypto ML-KEM-768 evaluation integration and pinned NIST FIPS 203 vector tests.
- [x] Pass 80 pinned ML-KEM-768 NIST test cases across key generation, encapsulation, decapsulation, and key checks.
- [x] Pass independent OpenSSL 3.5.10 byte-for-byte comparison for 25 encapsulation and 10 decapsulation vectors.
- [ ] Add bounded fuzzing and malformed-input boundary tests; no public byte-parsing API exists yet.


- [x] Evaluate a maintained Rust implementation for ML-KEM-768; ML-DSA and SLH-DSA evaluations remain open.
- [ ] Record implementation provenance, supported parameter sets, platform constraints, and known limitations.
- [x] Add pinned NIST ML-KEM-768 vectors and OpenSSL interoperability tests for the selected ML-KEM dependency.
- [ ] Review API and serialization design before stabilizing public interfaces.

## v0.3.0 — Developer preview

- [ ] Implement narrowly scoped wrappers around selected reviewed dependencies.
- [ ] Add fuzzing, malformed-input, and negative tests.
- [ ] Publish examples with explicit limitations and no production-readiness claims.

## v1.0.0 — Production consideration

- [ ] Independent security review and remediation.
- [ ] Documented support policy, compatibility guarantees, and release process.
- [ ] Reproducible release artifacts and software bill of materials.
- [ ] Production readiness decision based on evidence, not test status alone.

Dates and scope may change based on review findings and upstream standards or implementation changes.


## SNARG-PQ cybersecurity intelligence platform roadmap

The long-term objective is a unified cybersecurity intelligence platform for sovereign institutions and large enterprises. Cryptographic discovery and post-quantum posture are the initial developer-facing wedge—not the complete product. The strategic programme combines cryptographic posture management, AI AppSec, active telemetry and AI-agent threat detection, security governance, and approval-controlled security operations orchestration.

Use [the canonical project overview](PROJECT_OVERVIEW.md) for the current implementation baseline and explicit distinctions between implemented, experimental, design-in-progress, and not-yet-implemented capabilities. This roadmap describes objectives; it does not certify that those capabilities are shipped.

### Strategic workstreams

1. **Cryptographic intelligence:** expand evidence-backed discovery, asset relationships, cryptographic posture, and post-quantum migration workflows.
2. **Cybersecurity intelligence and AI AppSec:** correlate application, dependency, identity, workload, and policy context; add explainable, evidence-linked AI analysis.
3. **Active telemetry and AI-agent security:** develop collection, normalization, detection, and correlation for infrastructure, workloads, identities, and AI-agent activity.
4. **Enterprise governance and sovereign controls:** complete tenant isolation, identity, authorization, trust registries, audit, retention, data-residency, and deployment controls.
5. **Security operations orchestration:** deliver investigation workflows, AI-assisted playbooks, human approvals, and narrowly scoped auditable response actions.

### Security foundation currently under review

Draft engineering work is focused on PostgreSQL tenant authority, transaction-bound identity, trust-anchor/challenge verification, concurrency and lock-order contracts, and immutable audit/evidence. Tenant Assertion v1 remains a protocol proposal with unresolved owner conditions; Gate A remains open. These design/prototype tasks are prerequisites, not a production deployment or feature-completion claim.



### Phase 0 — Repository audit
- [x] Inspect current source, workflows, tests, dependencies and documentation.
- [x] Record the working baseline and compatibility constraints.
- [x] Document security, architecture and product gaps.
- [x] Select the smallest commercially valuable MVP.

### Phase 1 — Scanner safety and evidence quality
- [x] Escape repository-controlled values in Markdown and job summaries.
- [x] Enforce scan-root, symlink and workspace-member containment.
- [x] Bound TOML input size, workspace members and package entries.
- [x] Cover malicious Markdown values, path escape, workspace symlink escape and manifest-size limit with tests.
- [x] Identify renamed Cargo dependency packages and target-specific dependency tables in manifest fallback.
- [ ] Preserve current Action outputs and JSON schema v1 compatibility.

### Phase 2 — Portable Discover engine
- [ ] Define versioned evidence and finding contracts.
- [ ] Implement a Rust local CLI and normalized Cargo inventory.
- [x] Add bounded Cargo.lock dependency graph traversal and direct/transitive reachability evidence.
- [x] Add bounded lexical Rust crate-path reference detection with file/line evidence and explicit syntax-only limitations.
- [x] Add a hand-labelled lexical regression corpus, including an explicit known false-positive case and fixture-only precision/recall reporting.
- [x] Add pinned, attributed upstream Rust source excerpts for ML-KEM, ML-DSA, RSA, and X25519 plus a documentation-only negative case.
- [x] Add an offline benchmark runner for four complete, commit-pinned upstream Rust source files with explicit reviewed package labels and audited-file-only precision/recall.
- [ ] Add reproducible JSON v2, CBOM-compatible export and validated SARIF.
- [ ] Add deterministic before/after inventory comparison.

### Phase 3 — Design-partner platform
- [ ] Validate workflow and budget with 3–5 design partners.
- [ ] Define source-data retention, residency and processing boundaries.
- [ ] Implement minimal API, PostgreSQL schema, scan jobs and report storage.
- [ ] Add tenant-scoped authentication, authorization and audit events before multi-tenant use.
- [ ] Add a persisted-data UI after API and authorization contracts stabilize.

### Phase 4 — Enterprise governance and integrations
- [ ] RBAC, SSO, policies, exceptions and approvals.
- [ ] Read-only PKI, certificate, KMS and HSM metadata integrations.
- [ ] Human-reviewed migration plans and evidence collection.
- [ ] Expand language coverage based on validated customer demand.
