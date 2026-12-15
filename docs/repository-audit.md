# SNARG-PQ Repository Audit — Historical Baseline

> **Historical snapshot:** This document records the repository and product state inspected on 2026-12-04. Its early-stage conclusions and roadmap recommendations are not the current strategic product objective. Use the live default branch and current product specification for present status. The strategic objective is now a unified platform with the combined utility of SandboxAQ, Corma and Torq for sovereign institutions and large enterprises.


**Audit snapshot:** 2026-12-04  
**Repository:** `Subh10/SNARG-PQ`  
**Branch inspected:** `main`  
**Inspected tree commit:** `641edb35a3ddc42d2e5d88eabfcefe41ba1ccb8d`  
**Purpose:** Establish the existing implementation baseline before enterprise-platform changes.

## 1. Executive assessment

SNARG-PQ at the time of this audit was a working early-stage open-source developer tool with a Rust workspace, a composite GitHub Action backed by a Python Cargo dependency inventory scanner, an opt-in ML-KEM-768 evaluation integration, pinned NIST FIPS 203 test fixtures, and a separate OpenSSL interoperability harness.

It is **not yet an enterprise cryptographic intelligence SaaS platform**. The Rust Trust and Research crates are scaffolds. There is no API server, database, web application, organization or tenant model, identity provider integration, persistent scan service, billing system, certificate inventory connector, or enterprise deployment package.

The strongest existing commercial wedge is a developer-native **continuous cryptographic discovery and evidence platform** that starts with Rust/Cargo repositories and expands carefully. The Marketplace Action should remain independently useful and backward compatible. The first paid MVP should not attempt all five product pillars at once.

## 2. Repository inventory inspected

The default-branch recursive Git tree was retrieved without truncation. All non-vector source, configuration, workflow and documentation files listed below were inspected. Large vector fixture files were checked through their test runners and documented provenance rather than reproduced in this report.

### Root and operational files

- `README.md`
- `Cargo.toml`
- `rust-toolchain.toml`
- `.gitignore`
- `LICENSE`
- `SECURITY.md`
- `CONTRIBUTING.md`
- `action.yml`
- `tools/pqc_inventory.py`
- `tests/test_pqc_inventory.py`

### Rust workspace

- `crates/aegis-pq-core/Cargo.toml`
- `crates/aegis-pq-core/src/lib.rs`
- `crates/aegis-pq-core/src/ml_kem_eval.rs`
- `crates/aegis-pq-core/tests/ml_kem_keygen_vectors.rs`
- `crates/aegis-pq-core/tests/ml_kem_encapsulation_vectors.rs`
- `crates/aegis-pq-core/tests/ml_kem_decapsulation_vectors.rs`
- `crates/aegis-pq-core/tests/ml_kem_encapsulation_key_check_vectors.rs`
- `crates/aegis-pq-core/tests/ml_kem_decapsulation_key_check_vectors.rs`
- ML-KEM-768 FIPS 203 JSON fixtures under `crates/aegis-pq-core/tests/vectors/`
- `crates/aegis-pq-trust/Cargo.toml` and `src/lib.rs`
- `crates/aegis-pq-research/Cargo.toml` and `src/lib.rs`

### CI and interoperability

- `.github/workflows/ci.yml`
- `.github/workflows/marketplace-action.yml`
- `.github/workflows/openssl-interop.yml`
- `.github/workflows/release-install-smoke.yml`
- `interop/openssl_ml_kem_harness.c`
- `interop/run_openssl_ml_kem_vectors.py`

### Product and security documentation

- `docs/architecture.md`
- `docs/threat-model.md`
- `docs/roadmap.md`
- `docs/ml-kem-integration-evaluation.md`
- `docs/ml-kem-validation-plan.md`
- `docs/marketplace-listing.md`
- `docs/marketplace-preview-scope.md`
- `docs/release-notes-v0.1.0.md`

The tree contains no backend, frontend, database migration, API schema, container/deployment definition, package-manager lockfile at the workspace root, or additional language analyzer.

## 3. What works and must be preserved

### 3.1 Marketplace Action

The public composite Action is defined in `action.yml`. It invokes `tools/pqc_inventory.py` using Python 3 and exposes:

- Input `path`, default `.`.
- Input `fail-on-classical`, default `false`.
- Outputs `report`, `pqc-count`, and `classical-count`.

The scanner prefers `Cargo.lock`; if absent, it scans the root `Cargo.toml`, workspace dependency declarations, and member manifests matching workspace member glob patterns. It classifies a small explicit package-name list, emits JSON schema version 1 and Markdown, writes the GitHub job summary, and optionally fails when selected classical package names are found.

**Preserve:** the action identifier, published `v0.1.0` interface, output names, JSON schema v1 compatibility, Markdown summary, and report-only default. New functionality should be additive and versioned.

### 3.2 Rust workspace

The workspace uses Rust edition 2024, MSRV 1.87, resolver 2, `unsafe_code = "forbid"`, and Clippy warnings. It has three crates:

- `aegis-pq-core`: currently a scaffold plus an opt-in ML-KEM-768 self-test.
- `aegis-pq-trust`: explicitly scaffold-only; no certificate, PKI, key storage, or HSM operations.
- `aegis-pq-research`: explicitly a research scaffold with no algorithms implemented.

The ML-KEM module is gated behind `ml-kem-eval`; deterministic/hazmat functionality is separately gated behind `ml-kem-nist-vectors`. Do not convert this evaluation module into a production API without the documented release gates.

### 3.3 Cryptographic test evidence

The repository documents 80 pinned ML-KEM-768 FIPS 203 cases across key generation, encapsulation, decapsulation, and key checks. It also documents a separate OpenSSL 3.5.10 harness with byte-for-byte agreement for 25 encapsulation and 10 decapsulation cases.

These results are limited to the tested vectors and versions. They are not ACVP validation, FIPS 140 validation, side-channel assessment, certification, or an independent security audit. Preserve this exact distinction in all product and marketing material.

### 3.4 CI evidence at the inspected commit

GitHub Actions runs associated with inspected commit `641edb35a3ddc42d2e5d88eabfcefe41ba1ccb8d` were queried. The following push-triggered workflows report completed/success:

- CI — run #81, ID `47160660110`
- Marketplace Action — run #30, ID `47160660228`
- Released Action install smoke test — run #8, ID `47160660109`
- OpenSSL ML-KEM interoperability — run #38, ID `47160660172`

This is GitHub Actions evidence for that commit, not a substitute for future tests added by the enterprise platform work.

## 4. Gaps against the enterprise vision

| Capability | Current state | Gap |
|---|---|---|
| Rust dependency inventory | Working early-preview Action | Limited package-name classification; no comprehensive source analysis |
| Direct/transitive dependencies | Lockfile package inventory | No normalized dependency graph or provenance-rich paths in report |
| Rust API usage discovery | Not implemented | No Rust AST/HIR/source analyzer or evidence locations |
| Runtime usage observation | Not implemented | No runtime instrumentation; must remain a distinct evidence class |
| CBOM | Not implemented | No cryptographic asset schema or export |
| SARIF | Not implemented | No SARIF output |
| Risk intelligence | Not implemented | No evidence-backed scoring methodology |
| Migration management | Not implemented | No migration plans, tasks, status or validation workflow |
| Governance | Not implemented | No policies, exceptions, approvals or audit history |
| PKI/certificates/HSM/KMS | Trust scaffold only | No provider adapters or certificate inventory |
| SaaS API | Not implemented | No API server, OpenAPI contract or job orchestration |
| Persistence | Not implemented | No database schema, migrations or object storage |
| Multi-tenancy | Not implemented | No tenant model or isolation controls |
| Authentication/RBAC/SSO | Not implemented | No identity or authorization system |
| Web application | Not implemented | No frontend |
| Billing | Not implemented | No plans, metering or subscription logic |
| Deployment | Not implemented | No Docker, infrastructure-as-code, or operational runbooks |
| Security assurance | Preliminary docs and CI | No complete product threat model, fuzzing, independent review or compliance certification |

## 5. Findings and engineering risks

### High priority

1. **Untrusted report content can reach Markdown.** Package names, versions and family labels derived from repository-controlled TOML are interpolated into a Markdown table and GitHub job summary without escaping pipes, backticks, or line breaks. Treat all manifest and lockfile fields as untrusted. Escape Markdown table cells and add malicious-input regression fixtures before expanding scanner scope.

2. **Scan path and workspace globs are not bounded to the checkout root.** The action resolves the supplied path but does not enforce containment within an approved repository/workspace root. Workspace member patterns are also used with filesystem globbing without an explicit containment policy. Define and test a strict root boundary, symlink policy, maximum file sizes, and maximum manifest/member counts.

3. **Scanner resource bounds are absent.** There are no explicit limits for Cargo.lock/Cargo.toml size, number of package entries, workspace members, or generated report size. Add conservative configurable or documented limits and fail with clear errors.

4. **Dependency-name findings lack evidence context.** The output has category, package, version and family only. It does not preserve source manifest/lockfile evidence, dependency path, scope, or classification rule version. This limits explainability and enterprise auditability.

5. **The product has no tenant or backend security foundation.** No SaaS data plane exists. Tenant isolation, authorization, authentication, audit logs and secrets management must be designed before any multi-customer deployment—not retrofitted after a dashboard is built.

### Medium priority

6. **Manifest fallback is not equivalent to Cargo resolution.** It inventories declarations and labels them unresolved. It does not fully model Cargo's target-specific dependency tables, renamed package aliases, optional-feature activation, dependency inheritance semantics, or a resolved graph. Keep the report's evidence type explicit and use Cargo.lock as the preferred source.

7. **Classification coverage is intentionally incomplete.** The scanner has a fixed allowlist plus a `pqcrypto-` prefix. It does not identify all cryptographic crates, algorithms hidden behind general-purpose libraries, vendored code, FFI libraries, or application-level API use. Introduce a versioned registry with provenance and confidence, not a claim of exhaustive coverage.

8. **No root Cargo.lock is present.** The Rust workspace does not commit a lockfile. This weakens reproducibility of workspace development and CI dependency resolution. Decide and document the lockfile policy; for a library workspace, use an explicit reproducibility policy and pin/record the tested dependency graph in CI artifacts.

9. **GitHub workflow actions use mutable version tags.** Workflows use references such as `actions/checkout@v4`, `dtolnay/rust-toolchain@stable`, and `Swatinem/rust-cache@v2`. For a security product, pin third-party actions to reviewed full commit SHAs and add an update process.

10. **Security and architecture wording needs alignment.** `SECURITY.md` says the repository does not yet implement cryptographic operations, while the repository does contain an opt-in ML-KEM evaluation integration and tests. `docs/architecture.md` says no algorithm is currently implemented by the scaffold. Clarify that there is an experimental, feature-gated ML-KEM integration, but no approved production cryptographic API.

11. **The current tests are useful but narrow.** Python tests cover six core cases; missing coverage includes malicious Markdown values, path escape, symlink escape, oversized input, renamed package aliases, target-specific dependencies, feature gating and generated report schema stability.

12. **Dependency and release supply-chain automation is incomplete.** The roadmap itself leaves dependency/license automation open. Add Cargo audit/advisory review, license inventory, Dependabot or equivalent update automation, SBOM generation, provenance/signing plan and action SHA pinning.

### Lower priority / later platform gates

13. There is no source parser, AST analyzer, data-flow/reachability engine, runtime agent or instrumentation. Any future source-level result must be labelled separately from dependency presence and must not be described as runtime-observed.

14. There is no certificate, PKI, TLS endpoint, HSM or KMS inventory. Begin any such connector read-only, least-privilege and metadata-only; never ingest private keys.

15. There is no demonstrated enterprise-scale performance baseline. Establish representative repository fixtures, memory/time budgets, cancellation, queue back-pressure and tenant quotas before scaling.

16. The license file and repository metadata declare Apache-2.0. This confirms the repository's declared license; third-party dependency licenses and contributor ownership/assignment require separate due diligence.

## 6. Product recommendation: smallest commercially valuable MVP

The historical recommendation was to build the Rust cryptographic inventory wedge first. The current SNARG-PQ product direction has since expanded to active telemetry and agentic threat defense, AI-assisted AppSec, security governance and guarded response, integrated with cryptographic/PQC intelligence.

Initial target customer: a software security / product security team responsible for multiple Rust repositories and needing a repeatable, reviewable cryptographic dependency inventory.

MVP scope:

1. Preserve the Marketplace Action and standalone scanner.
2. Harden input handling, root containment, resource limits and Markdown/JSON output.
3. Add a versioned cryptographic package registry with provenance and explicit confidence/evidence types.
4. Produce a normalized inventory with stable finding IDs, source type, package/version, manifest path, dependency scope, scanner/registry version, timestamp and limitations.
5. Add a dependency graph when a lockfile is available; label manifest-only data as unresolved.
6. Add CBOM-compatible JSON export and SARIF output only for findings that can be mapped honestly to supported SARIF rules.
7. Add a local CLI so the same engine can run outside GitHub Actions and in private CI.
8. Add before/after report comparison and deterministic output.
9. Provide an optional upload API only after the local scanner and report contract are stable; do not make cloud upload mandatory.
10. Validate with 3–5 design partners before committing to broad enterprise integrations or the proposed pricing.

Explicitly defer: automatic algorithm replacement, runtime usage claims, broad language support, PKI/HSM/KMS writes, enterprise SSO, billing provider integration, and compliance certification.

## 7. Recommended architecture

Use a modular monolith and a portable scanner core.

- **Scanner core (Rust):** parsing, normalized evidence model, classification registry, deterministic finding IDs, dependency graph and report generation. Keep this usable as a local CLI and CI tool.
- **Compatibility adapter:** retain the existing Python composite Action for v0.1.0 consumers; incrementally have it invoke a versioned scanner binary only after packaging and cross-platform distribution are validated. Do not silently change the published v0.1.0 action.
- **Report contract:** versioned JSON schema, CBOM mapping, SARIF mapping, explicit evidence type and limitations.
- **Cloud control plane (later MVP slice):** one API service, PostgreSQL, background scan jobs and object storage. Use tenant-scoped authorization at every API/data access boundary.
- **Integrations:** GitHub App first, with least-privilege installation permissions and webhook verification. Avoid cloning private repository content into a hosted service unless required and explicitly disclosed.
- **Frontend:** build only after scan ingestion, persisted finding model and access-control contract exist. Use real persisted data, never fake findings in production.
- **Deployment:** local/self-hosted scanner first; hosted SaaS after a design-partner data-handling model and threat review.

## 8. Prioritized implementation sequence

### Phase 0 — Audit (this document)
- [x] Inspect repository tree and existing source/configuration/docs.
- [x] Record working capabilities and evidence.
- [x] Identify gaps and risks.
- [x] Select the narrowest valuable MVP.

### Phase 1 — Scanner safety and evidence quality
- [x] Escape all untrusted values in Markdown output.
- [x] Enforce scan-root and workspace-member path containment.
- [x] Add bounded input and workspace limits.
- [x] Add adversarial Markdown, path escape, symlink escape and size-limit tests.
- [ ] Add explicit evidence/source types and registry version to JSON.
- [ ] Add tests for package aliases and target-specific declarations.
- [ ] Preserve schema v1 and action output compatibility; introduce schema v2 additively.

### Phase 2 — Local Discover engine
- [ ] Define a versioned normalized cryptographic inventory model.
- [ ] Add stable finding identifiers and evidence references.
- [ ] Add dependency graph and direct/transitive distinction from lockfile data.
- [ ] Add CBOM and SARIF export with documented mapping limitations.
- [ ] Add local CLI and deterministic before/after comparison.

### Phase 3 — Design-partner service
- [ ] Validate the problem with security and platform engineering teams.
- [ ] Define data retention and private repository processing boundaries.
- [ ] Add a minimal API, PostgreSQL persistence, scan job lifecycle and report storage.
- [ ] Add tenant-scoped authorization and audit events before onboarding multiple organizations.
- [ ] Build a small persisted-data UI only after the API/data model stabilizes.

### Phase 4 — Enterprise governance and integrations
- [ ] RBAC, SSO, policies, exceptions and approval workflows.
- [ ] Read-only certificate/PKI/KMS/HSM metadata integrations.
- [ ] Migration workflow and verification.
- [ ] Additional language analyzers based on customer demand.

## 9. Acceptance and release gates

- Existing `@v0.1.0` behavior remains unchanged.
- Existing source and external demo workflows continue to pass.
- New scanner security tests cover malicious inputs and path boundaries.
- Every finding explains its evidence source and confidence.
- No claim of actual use or runtime reachability without corresponding evidence.
- CBOM/SARIF outputs are schema-validated and reproducible.
- Cloud onboarding is blocked until tenant isolation, authorization, retention, encryption, incident response and threat model reviews are implemented.
- No production cryptographic API or certification claim is introduced by this product phase.

## 10. Known limitations of this audit

This audit is based on the repository's public/default-branch Git tree and fetched text source files at the commit identified above, plus GitHub Actions run metadata for that commit. It did not run a local build in a clean environment, perform a penetration test, audit every upstream dependency, validate license provenance for all transitive packages, or conduct an independent cryptographic review. Large vector fixture contents were assessed through their metadata, provenance documentation and test runners rather than manually reproducing every vector in this report.


## 11. Implementation progress after the audit

The following first-phase scanner hardening changes were committed to `main` after the audit snapshot:

- Escaped repository-controlled values in Markdown table output.
- Restricted the selected scan root and resolved workspace member manifests to the checked-out workspace, including symlink resolution checks.
- Added explicit size/count limits for Cargo.lock, Cargo.toml, workspace member manifests, workspace members and package entries.
- Added manifest fallback handling for renamed package aliases and target-specific dependency tables.
- Added regression tests for malicious Markdown values, scan-root traversal, workspace symlink escape and input-size limits.

**Validation:** GitHub Actions CI run #85 completed successfully on commit `9aecd844cba99403d1bd7f0e736bf0c0a3ba7fd2`. Both the stable and Rust 1.87 jobs passed; Python scanner unit tests, formatting, Clippy, workspace tests, ML-KEM evaluation tests and NIST vector tests all passed. The current-branch Marketplace Action workflow also completed successfully on commit `742c4defd3ebc3d1eebd79341fdf0b2c633301ae` (run `47227011281`).

These changes are on `main`; they do not alter the already-published immutable `v0.1.0` tag. A future release must be versioned and tested separately before Marketplace consumers receive the hardened scanner.
