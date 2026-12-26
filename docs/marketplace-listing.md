# GitHub Marketplace Listing — SNARG-PQ Rust PQC Inventory

Recommended public listing metadata for the existing v0.1.0 developer preview.

## Listing identity

- **Marketplace title:** SNARG-PQ Rust PQC Inventory
- **Short description:** Inventory Rust cryptographic dependencies as an entry point to unified cybersecurity intelligence.
- **Primary category:** Code quality
- **Secondary positioning:** Security (select if the Marketplace submission UI offers a suitable secondary category)
- **Repository:** https://github.com/Subh10/SNARG-PQ
- **License:** Apache-2.0
- **Platform:** GitHub Actions
- **Ecosystem:** Rust / Cargo
- **Runtime:** Composite Action; Ubuntu runner with Python 3.11+
- **Branding:** Shield icon, blue (declared in action.yml)

## Product positioning

SNARG-PQ is building a unified cybersecurity intelligence platform and security intelligence model for sovereign institutions and large enterprises. Its strategic direction combines:

- **Cryptographic posture management:** cryptographic asset discovery, evidence provenance, dependency context, and post-quantum migration planning.
- **Cybersecurity intelligence and AI AppSec:** contextual correlation of application, identity, workload, dependency, policy, and security evidence, with explainable AI-assisted analysis.
- **Active telemetry:** continuous security telemetry and detection for workloads, infrastructure, identities, and AI-agent activity.
- **Enterprise governance:** tenant isolation, authorization, trust controls, auditability, retention, and sovereign deployment options.
- **Security operations orchestration:** investigation playbooks, human approval gates, and bounded, auditable response workflows.

These are platform objectives and development workstreams, not claims that the complete capabilities are currently available.

The currently published Marketplace Action is narrower: it inventories recognized post-quantum package names and a documented selection of classical public-key dependency names in Rust projects. It generates a machine-readable JSON report and a human-readable Markdown summary.

Position this Action as an initial developer-preview inventory capability—not as the complete SNARG-PQ platform, a cryptographic security scanner, an audit, or a quantum-safety certification. The Action does not deliver runtime telemetry, AI-agent threat detection, AI AppSec/AI SOC, hosted SaaS, or automated response.

## Features available in this Action

- Recognizes selected PQC package names, including ML-KEM, ML-DSA, SLH-DSA and the pqcrypto-* family.
- Separately reports a limited, documented set of classical public-key dependency names.
- Prefers resolved package entries from Cargo.lock and falls back to workspace Cargo.toml manifests.
- Supports Rust workspace member manifest discovery.
- Emits Markdown and JSON inventory reports.
- Exposes report path and package counts as GitHub Actions outputs.
- Offers an opt-in fail-on-classical policy gate.
- Uses Python's standard library; no third-party Python packages are installed.

## Quick start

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
        id: inventory
        uses: Subh10/SNARG-PQ@v0.1.0
        with:
          path: .
          fail-on-classical: "false"
      - name: Upload JSON inventory
        uses: actions/upload-artifact@v4
        with:
          name: snarg-pq-inventory
          path: ${{ steps.inventory.outputs.report }}
```

For stricter supply-chain pinning, replace the version tag with the full immutable commit SHA for the release.

## Inputs

| Input | Required | Default | Description |
|---|---:|---|---|
| `path` | No | `.` | Rust workspace root relative to the repository |
| `fail-on-classical` | No | `false` | Fail when selected classical public-key dependency names are detected |

## Outputs

| Output | Description |
|---|---|
| `report` | Path to the generated JSON report |
| `pqc-count` | Number of recognized PQC dependency entries |
| `classical-count` | Number of selected classical public-key dependency entries |

## Important limitations

This is a package-name inventory heuristic. It does not inspect runtime code paths, prove that a dependency is used, evaluate cryptographic configuration or protocol negotiation, detect every cryptographic library, or determine whether a repository is quantum-safe or vulnerable. Presence is not proof of use; absence is not proof of absence.

The Action does not provide cryptographic certification, compliance attestation, vulnerability assessment, or a production security verdict. Review findings in the context of your application and migration plans.

## Suggested Marketplace search terms

- post-quantum cryptography
- PQC
- Rust
- Cargo
- ML-KEM
- ML-DSA
- SLH-DSA
- cryptography inventory
- quantum migration
- cryptographic posture management
- cybersecurity intelligence
- AI AppSec
- security telemetry

## Submission checklist

- [x] Public repository and Apache-2.0 license
- [x] action.yml metadata, inputs, outputs and branding
- [x] README setup and usage documentation
- [x] Automated tests and Marketplace smoke workflow
- [x] v0.1.0 release notes published
- [x] Create and publish the `v0.1.0` Git tag and GitHub Release
- [x] Confirm release tag points to the final validated commit
- [x] Submit/enable the Action in GitHub Marketplace
- [x] Review listing preview, category and search terms in GitHub's submission UI
- [x] Confirm Marketplace listing is publicly visible
- [x] Released Action install smoke test against `@v0.1.0` passes for PQC-only, classical-only, mixed, and policy-failure cases

**Marketplace administration note:** This file and action.yml update the repository's listing materials and Action metadata. The live Marketplace listing title, short description, and screenshots must still be reviewed and saved in GitHub's Marketplace listing editor.

Do not imply cryptographic certification or exhaustive dependency coverage in the Marketplace listing.
