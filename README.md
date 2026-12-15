# SNARG-PQ

**Continuous security intelligence for agentic threats, application risk, enterprise assets, and post-quantum cryptography.**

**Product objective:** Build a unified platform with the combined strategic utility of SandboxAQ, Corma and Torq, designed from the ground up for sovereign institutions and large enterprises. SNARG-PQ aims to unite cryptographic and post-quantum intelligence, enterprise asset/security governance, AI-assisted application security, active security telemetry, agentic-threat detection and approval-controlled response in one evidence-first system. This is a strategic product objective—not a claim of current feature parity or completed implementation.

SNARG-PQ is being built for environments with demanding requirements for sovereignty, tenant isolation, identity assurance, auditability, deployment control, data residency, operational resilience and human accountability. These requirements must shape the architecture, threat model, deployment model and release gates from the beginning.

SNARG-PQ is being built as an integrated defensive security platform for organizations that need to understand what is exposed, detect suspicious activity as it unfolds, investigate incidents with verifiable evidence, and coordinate tightly governed response.

Its product direction brings together four connected capabilities:

- **Active telemetry and agentic threat detection:** continuously ingest security events, correlate behavior across identities, workloads, applications, cloud control planes, endpoints and networks, and surface evidence-backed attack stories—including machine-speed, multi-step activity associated with agentic offensive frameworks.
- **AI application security:** connect code, dependency and runtime evidence to explainable security findings, risk context and human-reviewed remediation workflows.
- **Security governance and automation:** maintain asset and ownership context, enforce policy and approval boundaries, and coordinate auditable response through scoped integrations.
- **Cryptographic intelligence and post-quantum readiness:** discover cryptographic dependencies and assets, preserve evidence provenance, assess migration exposure and support accountable PQC planning.

These capabilities are designed to work as one system: **observe → correlate → investigate → decide → respond → audit**. SNARG-PQ's differentiator is the connection between live security operations, workload and identity authority, asset governance, and cryptographic/PQC posture—not a claim of feature parity with any individual vendor.

## Product status: what exists and what is being built

SNARG-PQ is under active development. The product direction is broader than the currently released developer tool; the status below distinguishes working code from architecture and planned capabilities.

| Capability | Current status |
|---|---|
| Rust cryptographic dependency inventory GitHub Action | Published v0.1.0 developer preview |
| Read-only Rust Discover CLI and evidence-labelled inventory | Implemented; coverage and accuracy remain bounded |
| Cryptographic asset graph, evidence and classification foundations | Under active development; review and integration required |
| Security-event contracts, tenant-scoped persistence and connector framework | Open draft implementation work; not yet a production telemetry service |
| Live telemetry ingestion, authenticated vendor connectors and durable streaming pipeline | Not yet production-implemented |
| Behavioral correlation, agentic attack detection and live SOC case management | Product capability under development; not yet a production detection service |
| AI-assisted AppSec review and provider governance | Foundations under development; production assurance remains outstanding |
| Approval-controlled security orchestration and connector dispatch | Foundations under development; end-to-end security validation required |
| Production cryptographic APIs and enterprise PKI/KMS integrations | Not currently offered |

The immediate product priority includes **active telemetry and behavioral detection for agentic offensive activity**. This requires authenticated sources, reliable event delivery, cross-domain correlation, evidence-linked alerts, incident workflows and approval-controlled containment. A schema or connector interface alone is not a live SOC.

## Active telemetry and agentic threat defense

Modern offensive automation can chain reconnaissance, identity abuse, exploitation, privilege escalation and data-access activity faster than manual triage can follow. SNARG-PQ is being designed to detect the behavior and attack progression—not to rely on a single tool signature or to label activity as ARTEX based on one indicator.

The intended telemetry model correlates:

- Identity and access events, including interactive and workload identities.
- Endpoint and process activity.
- Network flow, DNS, proxy and egress signals.
- Application, API gateway and administrative activity.
- Cloud control-plane and sensitive data-plane events.
- Database access and authorization events.
- CI/CD, repository and software supply-chain signals.
- Agent, model, tool and workload-dispatch activity where instrumented.

The target workflow is to normalize and authenticate events, preserve source provenance, correlate sequences, create evidence-backed alerts and incident timelines, then propose response actions. Containment must be policy-scoped, re-authorized at execution time, auditable and approval-gated according to impact. No autonomous destructive response is implied.

Initial validation will use synthetic and replayed telemetry. Production connector coverage, detection latency, throughput, false-positive rates, retention, high availability and recovery behavior must be measured and published before service-level claims are made.

## Available today: GitHub Action — Rust PQC Inventory

The published Action inventories recognized post-quantum package names and selected classical public-key cryptography dependencies in Rust repositories.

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

The Action reads `Cargo.lock` when available, otherwise it falls back to direct dependencies in `Cargo.toml`. It writes a Markdown summary to the Actions job summary and a JSON report to the runner temporary directory; the report path and category counts are exposed as outputs.

Inputs:
- `path`: Rust workspace directory, default `.`.
- `fail-on-classical`: optional policy gate that fails when selected classical public-key package names are found. Default `false`.

Outputs:
- `report`: path to the generated JSON report.
- `pqc-count`: recognized post-quantum package entries.
- `classical-count`: selected classical public-key package entries.

**Inventory limitations:** classification is based on package names and a deliberately limited registry. Dependency presence does not prove runtime use; absence does not prove that no cryptography is present. The Action does not inspect algorithms, key sizes, protocols, source-level use or runtime behavior. A finding is a prompt for engineering review, not a vulnerability verdict.

## Local Discover CLI

Build and run the read-only Rust CLI against a Cargo project:

```bash
cargo run -p aegis-pq-core --bin aegis-pq-discover -- scan /path/to/rust-project > snarg-pq-report.json
```

The CLI prefers `Cargo.lock` and falls back to the root `Cargo.toml` plus bounded workspace member manifests. It does not invoke Cargo, execute project code or write into the scanned repository. It records dependency and lexical source-reference evidence with explicit limitations.

The bundled registry is intentionally narrow and is not a complete cryptographic ecosystem catalogue. Package-name matches do not establish runtime use, enabled algorithms, algorithm configuration or quantum safety. The source scanner is lexical; it does not resolve aliases, type-check code, establish call reachability or prove runtime use. CBOM, SARIF and runtime observation are not implemented by this CLI.

## Cryptographic evaluation status

The repository contains an opt-in ML-KEM-768 evaluation integration, pinned NIST FIPS 203 test vectors and an OpenSSL interoperability harness. These are useful engineering test artifacts, but they are **not** ACVP validation, FIPS 140 validation, a side-channel assessment, independent security audit or production-security certification.

The ML-KEM code remains an evaluation integration, not a stable production cryptographic API. Do not enable test-only deterministic-vector features in production builds. SNARG-PQ does not currently offer a production cryptographic service or authorize use of this evaluation code to protect real data.

## Architecture and security principles

- Tenant identity must come from a verified server-side principal/session, never from an event or request payload alone.
- Telemetry sources must be authenticated; timestamps and connector metadata supplied by callers are not automatically trusted.
- Event ingestion must be bounded, replay-resistant, idempotent and resilient to backpressure and retries.
- Detection output must distinguish observed facts, correlated evidence and model-generated hypotheses.
- AI outputs must be evidence-linked, policy-constrained and reviewable; model confidence is not proof.
- Response actions must be least-privilege, scoped, re-authorized at execution time and durably audited.
- Cryptographic evaluation code remains isolated from production product services until the required review and release gates pass.
- Customer telemetry is not used for model training by default.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 -m unittest discover -s tests -v
```

Rust 1.87 is the minimum supported toolchain. Python 3.11+ is required for the inventory scanner.

## Documentation

- [Product specification](docs/PRODUCT_SPEC.md)
- [Architecture](docs/architecture.md)
- [Roadmap](docs/roadmap.md)
- [Threat model](docs/threat-model.md)
- [Security policy](SECURITY.md)
- [Telemetry and agentic threat response scope](https://github.com/Subh10/SNARG-PQ/issues/180)
- [Marketplace listing scope](docs/marketplace-preview-scope.md)

## Project status and release policy

SNARG-PQ is not yet a production-ready, fully integrated security platform. Production telemetry ingestion, authenticated production connectors, behavioral detection, SOC case management, reliable streaming operations, deployment hardening and independent security review remain release gates. The published GitHub Action is a developer-preview inventory tool and should be evaluated within its stated limitations.

We will describe capabilities as production-ready only after implementation, exact-commit validation, adversarial testing, operational evidence and appropriate independent review.

## License

Apache-2.0. See [LICENSE](LICENSE).
