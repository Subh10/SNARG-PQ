# SNARG-PQ

**Unified cybersecurity intelligence for sovereign institutions and large enterprises.**

SNARG-PQ is building a cybersecurity intelligence platform and security intelligence model that combines cryptographic posture management, AI application security (AI AppSec), active security telemetry, enterprise governance, and controlled security operations orchestration.

Its initial developer-facing capabilities are an early-preview cryptographic dependency inventory GitHub Action and a read-only Rust Discover CLI. The wider platform objective is to connect cryptographic assets, application and workload context, identity, policy, and operational telemetry—then support evidence-backed analysis, AI-agent threat detection, and approval-controlled response workflows.

SNARG-PQ is not just a PQC library or dependency scanner. Cryptographic discovery is the starting point for a broader security intelligence platform. The enterprise identity and PostgreSQL authority work is currently in design/prototype review; runtime telemetry, AI SOC, hosted SaaS, and automated response are not yet released capabilities.

**Current development status:** See the [canonical product overview and verified implementation status](docs/PROJECT_OVERVIEW.md), [product specification](docs/PRODUCT_SPEC.md), [architecture](docs/architecture.md), and [roadmap](docs/roadmap.md). These distinguish released early-preview tools from experimental work, open design reviews, and future objectives.

> **Security status:** The GitHub Action and CLI are early previews, not complete cryptographic audits. ML-KEM-768 is an evaluation integration, not a stable production cryptographic API or FIPS/ACVP validation. The enterprise security architecture is not yet production-ready. Do not use this repository as a production cryptographic service or to protect real data.

## Available today: GitHub Action — Rust PQC Inventory

Use SNARG-PQ to inventory recognized post-quantum packages and selected classical public-key cryptography dependencies in a Rust repository.

```yaml
name: PQC dependency inventory

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  pqc-inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Inventory cryptography dependencies
        id: snarg-pq
        uses: Subh10/SNARG-PQ@v0.1.0
        with:
          path: .
          fail-on-classical: "false"
```

The action reads `Cargo.lock` when available, otherwise it falls back to direct dependencies in `Cargo.toml`. It writes a Markdown summary to the Actions job summary and a JSON report to the runner temporary directory; the report path and category counts are exposed as action outputs.

Inputs:
- `path`: Rust workspace directory, default `.`.
- `fail-on-classical`: optional policy gate that fails when selected classical public-key package names are found. Default `false`.

Outputs:
- `report`: path to the generated JSON report.
- `pqc-count`: recognized post-quantum package entries.
- `classical-count`: selected classical public-key package entries.

**Important limitations:** classification is based on package names and a deliberately limited list. Dependency presence does not prove runtime use; absence does not prove that no cryptography is present. The action does not inspect algorithms, key sizes, protocols, source-level usage, or runtime behavior. A finding is a prompt for engineering review, not a vulnerability verdict.

For a report artifact, add `actions/upload-artifact` to your workflow using the `report` output path. Pin third-party actions to reviewed immutable commit SHAs in security-sensitive workflows.

## Local Discover CLI (early preview)

Build and run the read-only Rust CLI against a Cargo project:

```bash
cargo run -p aegis-pq-core --bin aegis-pq-discover -- scan /path/to/rust-project > aegis-pq-report.json
```

The CLI prefers `Cargo.lock` and falls back to the root `Cargo.toml` plus bounded workspace member manifests. JSON is written to stdout; a concise scan summary is written to stderr. It does not invoke Cargo, execute project code, or write into the scanned repository. Manifest fallback supports explicit workspace members and one-level trailing-wildcard patterns such as `crates/*`, `[workspace.dependencies]` inheritance via `workspace = true`, and normal, development, build, and target-specific dependency tables. Excluded members are skipped. It does not invoke Cargo, execute project code, or write into the scanned repository. Lockfiles are limited to 64 MiB; each manifest is limited to 4 MiB and workspace discovery to 2,000 members. Symlinks resolving outside the scan root are rejected.

**Current registry and CLI limitations:** the CLI applies a bundled, versioned registry (`2026.12.0`) using exact Cargo package names for named crates and one explicit `pqcrypto-` family prefix. Rules include a stable rule ID and source reference in each finding. Unknown names remain `unclassified`; package-name matches do not establish runtime use, enabled algorithms, algorithm configuration, or quantum safety. The registry is intentionally narrow and is not a complete cryptographic ecosystem catalogue. Workspace discovery supports explicit member paths and one-level trailing-wildcard patterns; complex glob patterns are not supported. When a lockfile and identifiable workspace package roots are present, the CLI follows Cargo.lock dependency edges and labels reachable packages direct or transitive by graph distance. Ambiguous edges are skipped rather than guessed. Cargo.lock does not preserve dev/build/target dependency kinds, and this graph view does not prove runtime use. Without identifiable workspace roots, lockfile package scope remains unknown. The CLI also scans bounded Rust source files for recognized crate-root paths, ignoring comments and string literals and recording file/line evidence. This is lexical syntax evidence only: it does not resolve aliases, type-check code, establish call reachability, or prove runtime use. A pinned upstream-excerpt regression corpus covers ML-DSA, ML-KEM, RSA, and X25519 crate paths; see [the source scanner corpus notes](docs/source-scanner-benchmark.md). A separate reproducible benchmark runner compares findings against reviewed labels in four complete, commit-pinned upstream source files; see [the audited-file benchmark](benchmarks/source-scanner/README.md). Its first measured run detected all five labelled package references across the four audited files (5 TP, 0 FP, 0 FN); precision and recall were both 1.00 within that narrow benchmark. These figures are not estimates of whole-repository or Rust-ecosystem accuracy. CBOM, SARIF, and runtime observation are not implemented. A small hand-labelled regression corpus contains 14 positive crate-root examples, 8 negative examples, and 1 deliberate false positive (a nested module named like a recognized crate). Fixture-only precision is 14/15 (93.3%) and recall is 14/14 (100%); these figures are not estimates of real-world accuracy.

## Platform architecture

SNARG-PQ is being developed around an evidence-first cryptographic asset graph, policy-aware trust controls, and auditable workflow execution. Existing Rust workspace crates retain their historical `aegis-pq-*` package identifiers for compatibility; these are implementation identifiers, not the public product brand.

## Cryptographic direction

The standards roadmap prioritizes:
- **ML-KEM** (FIPS 203) for key encapsulation.
- **ML-DSA** (FIPS 204) for digital signatures.
- **SLH-DSA** (FIPS 205) for hash-based digital signatures.

### ML-KEM-768 evaluation evidence

The opt-in ML-KEM evaluation uses RustCrypto `ml-kem` 0.3.4. The repository's pinned ML-KEM-768 test corpus includes 80 NIST ACVP-Server FIPS 203 test cases across key generation, encapsulation, decapsulation, and key checks. A separate OpenSSL 3.5.10 harness matched 25 encapsulation and 10 decapsulation expected outputs byte-for-byte.

These are test results for the covered cases, not ACVP validation, FIPS 140 validation, a side-channel assessment, independent security audit, or production-security certification. The OpenSSL deterministic `ikme` parameter is used only in the isolated interoperability test harness.

Enable evaluation tests locally with:

```bash
cargo test --workspace --features aegis-pq-core/ml-kem-eval
cargo test --workspace --features aegis-pq-core/ml-kem-nist-vectors
```

Do not enable the test-only `ml-kem-nist-vectors` feature in production builds.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 -m unittest discover -s tests -v
```

Rust 1.87 is the minimum supported toolchain. Python 3.11+ is required for the inventory scanner.

## SNARG-PQ product direction and implementation status

SNARG-PQ's long-term objective is a unified cybersecurity intelligence platform for sovereign institutions and large enterprises. The product combines five strategic workstreams:

- **Cryptographic posture management:** discover cryptographic assets, preserve evidence provenance, map dependencies, and support post-quantum migration planning.
- **Cybersecurity intelligence and AI AppSec:** correlate application, identity, workload, dependency, policy, and security evidence; develop explainable AI-assisted security analysis.
- **Active telemetry:** build continuous security telemetry and detection for workloads, infrastructure, identities, and AI-agent activity.
- **Enterprise governance:** establish tenant isolation, authorization, trust controls, auditability, retention, and sovereign deployment options.
- **Security operations orchestration:** develop investigation playbooks, human approval gates, and bounded, auditable response workflows.

### Implementation status

| Area | Current status |
|---|---|
| Rust dependency inventory Action | Implemented — early preview |
| Rust Discover CLI and bounded lexical source-reference scanner | Implemented — early preview |
| Versioned cryptographic registry and evidence-labelled findings | Partially implemented |
| Cargo dependency relationship analysis | Partially implemented |
| Full cryptographic asset graph and continuous posture management | Under development |
| ML-KEM-768 | Experimental evaluation only |
| ML-DSA / SLH-DSA production integrations | Not implemented |
| CBOM / SARIF export | Not implemented |
| Runtime security telemetry and AI-agent threat detection | Not implemented as a released capability |
| AI AppSec / AI SOC / agentic threat correlation | Not implemented as released capabilities |
| PostgreSQL tenant authority and transaction-bound identity | Design/prototype work in draft review; not production-ready |
| Hosted API, enterprise dashboard, and multi-tenant SaaS | Not implemented |
| Approval-controlled response orchestration | Not implemented |

The active security-engineering programme is reviewing PostgreSQL authority boundaries, tenant identity, trust-anchor and challenge handling, transaction-bound verification, concurrency and lock-order contracts, and audit/evidence integrity. These open design and prototype changes are not yet shipped or approved for production. Tenant Assertion v1 still has unresolved protocol-owner conditions and Gate A remains open. CI success on a draft PR does not establish production readiness.

See [the canonical product overview](docs/PROJECT_OVERVIEW.md) for the full AEO/answer-engine summary, status definitions, FAQs, and architecture objectives. The [repository audit](docs/repository-audit.md) is a historical baseline and should not override the current status table.

## Security and project status

Read [SECURITY.md](SECURITY.md), [docs/threat-model.md](docs/threat-model.md), [docs/ml-kem-validation-plan.md](docs/ml-kem-validation-plan.md), [docs/marketplace-preview-scope.md](docs/marketplace-preview-scope.md), and the [GitHub Marketplace listing](docs/marketplace-listing.md).

SNARG-PQ and its GitHub Action are early developer previews. The cryptographic workspace remains under evaluation; production APIs, fuzzing of public parsing boundaries, ML-DSA/SLH-DSA integrations, and independent security review remain future work.

## License

Apache-2.0. See [LICENSE](LICENSE).
