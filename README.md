# SNARG-PQ

**Unified cryptographic intelligence, security governance, and security automation for sovereign institutions and large enterprises.**

SNARG-PQ is an evolving platform for cryptographic discovery, post-quantum readiness, security governance, and approval-controlled security automation. The current usable entry points are a Rust cryptographic dependency inventory GitHub Action and an early-preview, read-only Rust Discover CLI. Additional platform capabilities are being built in staged increments; this repository is not yet a complete enterprise SaaS or production cryptographic service.

## Current implementation status

The authoritative, machine-readable status registry is [docs/implementation-status.json](docs/implementation-status.json); the readable summary is [docs/implementation-status.md](docs/implementation-status.md). Statuses describe what is actually implemented and validated, not the long-term product vision.

| Capability | Status | Scope / qualification |
|---|---|---|
| Rust dependency inventory | **Implemented** | GitHub Action inventories recognized package names from Cargo.lock or Cargo.toml; classification is intentionally limited. |
| GitHub Actions integration | **Implemented** | Composite Action, report output and workflow integration. |
| Local Discover CLI | **Early preview** | Read-only Cargo workspace inventory; does not execute project code. |
| Cryptographic asset graph | **Under development** | Dependency relationships and normalized asset modelling are evolving; not a complete enterprise graph. |
| Evidence provenance | **Partially implemented** | Rule references and file/line evidence exist for supported findings; provenance coverage is not comprehensive. |
| Rust source-level discovery | **Early lexical scanner** | Recognized crate-root syntax only; not a full Rust parser, data-flow engine, or runtime detector. |
| ML-KEM-768 | **Implemented experimentally** | Opt-in evaluation integration and pinned test vectors; not a production cryptographic API or validation certificate. |
| ML-DSA integration | **Not implemented** | Registry recognition is not an algorithm implementation. |
| SLH-DSA integration | **Not implemented** | Standards tracking only. |
| CBOM generation | **Not implemented** | Current JSON is not a validated CBOM export. |
| SARIF export | **Not implemented** | No SARIF exporter. |
| AI-powered security analysis | **Roadmap** | No production AI analysis engine. |
| Enterprise governance | **Foundation only** | Early authorization, policy, identity and audit foundations; not a complete governance product. |
| SaaS dashboard/API | **Not implemented** | No generally available hosted dashboard or product API. |
| Multi-tenant architecture | **Not implemented** | Do not treat experimental tenant-isolation work or unmerged development branches as a supported multi-tenant SaaS. |

## Available today: SNARG-PQ Cryptographic Discovery Action

The GitHub Action is the currently implemented CI entry point into the broader SNARG-PQ platform. **Its shipped scope today is Rust cryptographic dependency inventory**—it does not yet deliver the full cryptographic asset graph, AI analysis, enterprise governance, or security orchestration roadmap.

```yaml
name: SNARG-PQ inventory
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Inventory cryptographic dependencies
        id: snarg-pq
        uses: Subh10/SNARG-PQ@v0.1.1
        with:
          path: .
          fail-on-classical: "false"
```

The Action prefers Cargo.lock and falls back to Cargo.toml when needed. It publishes a Markdown job summary and a JSON report path, with package category counts as outputs. The registry is narrow and package-name-based: dependency presence does not prove runtime use, enabled algorithms, protocol configuration, or quantum safety. The Action is inventory assistance, not a cryptographic audit or certification.

## Local Discover CLI — early preview

Build and run the read-only CLI:

```bash
cargo run -p snarg-pq-core --bin snarg-pq-discover -- scan /path/to/rust-project > snarg-pq-report.json
```

The CLI reads Cargo.lock when available, otherwise bounded Cargo.toml workspace manifests. It emits JSON to stdout and a concise summary to stderr. It does not invoke Cargo, execute project code, or write into the scanned repository. Workspace discovery and source scanning have explicit bounds; source findings are lexical syntax evidence, not proof of call reachability or runtime use.

## Rust workspace

- `snarg-pq-core` — dependency inventory, Discover CLI, evidence model, source scanner, and opt-in experimental ML-KEM evaluation.
- `snarg-pq-trust` — trust/identity/PKI integration boundary; currently a foundation/scaffold, not a complete provider product.
- `snarg-pq-research` — isolated research and benchmark boundary; not a production dependency.

The directory names, Cargo package names, CLI invocation and documentation use the SNARG-PQ identity. Historical references in immutable release artifacts or external consumer workflows may remain as compatibility history; they are not current product branding.

## Cryptographic evaluation boundary

The ML-KEM-768 evaluation is feature-gated. The repository includes pinned FIPS 203 test material and a separate OpenSSL interoperability harness for the tested cases. Those results are not ACVP validation, FIPS 140 validation, side-channel assessment, independent cryptographic review, or production-security certification. Do not use the experimental code to protect real data.

ML-DSA and SLH-DSA algorithm integrations are not implemented. Their appearance in a package registry or roadmap does not imply implementation.

## Product direction

The product objective is to **build a unified platform and Cybersecurity Intelligence Model with the combined strategic utility of SandboxAQ, Corma, and Torq, designed from the ground up for both sovereign institutions and large enterprises**. Its intended scope brings together cryptographic posture intelligence and post-quantum migration, AI-driven AppSec and security governance, active telemetry, behavioral detection, investigation, and approval-controlled security orchestration. This is the product north star—not a claim that every capability is already implemented. Current implementation and validation status remain defined by the status registry. See [the SNARG-PQ product north star](docs/PRODUCT_NORTH_STAR.md).

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 -m unittest discover -s tests -v
```

Rust 1.87 is the minimum supported toolchain; Python 3.11+ is required for the inventory Action.

## Security and documentation

See [SECURITY.md](SECURITY.md), [docs/threat-model.md](docs/threat-model.md), [docs/architecture.md](docs/architecture.md), [docs/PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md), and [docs/repository-audit.md](docs/repository-audit.md).

SNARG-PQ remains an early developer preview. Do not interpret feature status as a production-readiness claim.

## License

Apache-2.0. See [LICENSE](LICENSE).
