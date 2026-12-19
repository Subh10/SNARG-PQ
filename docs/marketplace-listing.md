# GitHub Marketplace Listing — AEGIS-PQ Rust PQC Inventory

Recommended public listing metadata for the v0.1.0 developer preview.

## Listing identity

- **Marketplace title:** AEGIS-PQ Rust PQC Inventory
- **Short description:** Inventory post-quantum and classical cryptography dependencies in Rust projects.
- **Primary category:** Code quality
- **Secondary positioning:** Security (select if the Marketplace submission UI offers a suitable secondary category)
- **Repository:** https://github.com/Subh10/Subh10-aegis-pq
- **License:** Apache-2.0
- **Platform:** GitHub Actions
- **Ecosystem:** Rust / Cargo
- **Runtime:** Composite Action; Ubuntu runner with Python 3.11+
- **Branding:** Shield icon, blue (declared in action.yml)

## Marketplace description

### Understand your Rust project's cryptographic dependency landscape

Prepare for the post-quantum transition with a lightweight inventory of cryptography-related dependencies in your Rust projects.

AEGIS-PQ Rust PQC Inventory scans Cargo.lock or Cargo.toml workspace manifests, identifies recognized post-quantum cryptography (PQC) package names and a documented selection of classical public-key cryptography dependencies, then generates a machine-readable JSON report and a human-readable Markdown summary.

Use it as an inventory step in your post-quantum migration workflow—not as a cryptographic security scanner, audit, or compliance verdict.

### Features

- Recognizes selected PQC package names, including ML-KEM, ML-DSA, SLH-DSA and the pqcrypto-* family.
- Separately reports a limited, documented set of classical public-key dependency names.
- Prefers resolved package entries from Cargo.lock and falls back to workspace Cargo.toml manifests.
- Supports Rust workspace member manifest discovery.
- Emits Markdown and JSON inventory reports.
- Exposes report path and package counts as GitHub Actions outputs.
- Offers an opt-in fail-on-classical policy gate.
- Uses Python's standard library; no third-party Python packages are installed.

### Quick start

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
        uses: Subh10/Subh10-aegis-pq@v0.1.0
        with:
          path: .
          fail-on-classical: "false"
      - name: Upload JSON inventory
        uses: actions/upload-artifact@v4
        with:
          name: aegis-pq-inventory
          path: ${{ steps.inventory.outputs.report }}
```

For stricter supply-chain pinning, replace the version tag with the full immutable commit SHA for the release.

### Inputs

| Input | Required | Default | Description |
|---|---:|---|---|
| `path` | No | `.` | Rust workspace root relative to the repository |
| `fail-on-classical` | No | `false` | Fail when selected classical public-key dependency names are detected |

### Outputs

| Output | Description |
|---|---|
| `report` | Path to the generated JSON report |
| `pqc-count` | Number of recognized PQC dependency entries |
| `classical-count` | Number of selected classical public-key dependency entries |

### Important limitations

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

Do not imply cryptographic certification or exhaustive dependency coverage in the Marketplace listing.
