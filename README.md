# AEGIS-PQ

**Inventory post-quantum and classical cryptography dependencies in Rust projects.**

AEGIS-PQ is an early-stage, Rust-first project. Its GitHub Action inventories selected cryptography dependency names in Rust workspaces, while its opt-in ML-KEM-768 evaluation track includes pinned NIST vectors and independent OpenSSL interoperability tests.

> **Security status:** The GitHub Action is a dependency inventory, not a cryptographic audit or quantum-safety certification. The ML-KEM code is an evaluation integration, not a stable production cryptographic API. Do not use this repository as a production cryptographic service or to protect real data.

## GitHub Action: Rust PQC Inventory

Use AEGIS-PQ to inventory recognized post-quantum packages and selected classical public-key cryptography dependencies in a Rust repository.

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
        id: aegis-pq
        uses: Subh10/Subh10-aegis-pq@v0.1.0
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

## Project pillars

- **AEGIS-PQ Core** — developer-facing cryptographic abstractions and standards-based algorithm integrations.
- **AEGIS-PQ Trust** — future certificate, identity, PKI, and HSM/KMS integration work.
- **AEGIS Research Lab** — experimental algorithms and reproducible research isolated from production paths.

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

## Enterprise product direction

The next product milestone is **AEGIS-PQ Discover**, an evidence-based cryptographic inventory engine for Rust repositories. The broader enterprise strategy now includes a separately gated **Frontier Defensive Intelligence** track: a model-ready security context and evaluation platform that begins with approved external models and may later support specialized AEGIS-PQ defensive models. This is a roadmap objective, not a claim that such a model currently exists. See [the Frontier Defensive Intelligence roadmap](docs/FRONTIER_DEFENSIVE_INTELLIGENCE_ROADMAP.md) and [the enterprise MVP architecture](docs/AEGIS_ENTERPRISE_MVP_ARCHITECTURE.md). The repository audit, MVP specification, and staged architecture are documented in [docs/repository-audit.md](docs/repository-audit.md), [docs/PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md), and [docs/architecture.md](docs/architecture.md). Enterprise capabilities are planned incrementally; they are not yet implemented in this repository.

## Security and project status

Read [SECURITY.md](SECURITY.md), [docs/threat-model.md](docs/threat-model.md), [docs/ml-kem-validation-plan.md](docs/ml-kem-validation-plan.md), [docs/marketplace-preview-scope.md](docs/marketplace-preview-scope.md), and the [GitHub Marketplace listing](docs/marketplace-listing.md).

The GitHub Action is an early developer preview. The cryptographic workspace remains under evaluation; production APIs, fuzzing of public parsing boundaries, ML-DSA/SLH-DSA integrations, and independent security review remain future work.

## License

Apache-2.0. See [LICENSE](LICENSE).
