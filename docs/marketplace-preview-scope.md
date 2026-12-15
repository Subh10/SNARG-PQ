# SNARG-PQ GitHub Marketplace Preview — Historical Action Scope

**Working product at v0.1.0:** SNARG-PQ Rust PQC Inventory  
**Distribution:** GitHub Marketplace Action, backed by a small dependency-free Python scanner  
**Target:** First public developer-preview release, not a cryptographic product certification.

## User problem

Rust maintainers need a quick, repeatable way to inventory post-quantum cryptography dependencies in a repository and identify where a migration assessment may be needed. Today this often requires manually inspecting Cargo manifests and lockfiles.

## v0.1.0 action behavior

The action will:
1. Read a target Rust workspace's Cargo.lock (preferred) and Cargo.toml.
2. Inventory recognized PQC-related packages, including ML-KEM, ML-DSA, SLH-DSA and known PQC provider crates.
3. Separately identify selected classical/public-key cryptography dependencies that may deserve migration review.
4. Emit a concise Markdown summary in the GitHub Actions job summary and a machine-readable JSON report whose path is exposed as an action output; consuming workflows can upload it as an artifact.
5. Support a configurable report-only mode and an opt-in failure threshold for policy enforcement.

## Explicit non-goals

- It does not inspect cryptographic correctness, runtime usage, key sizes, protocol negotiation, or cryptographic configuration.
- It does not certify that a repository is quantum-safe or vulnerable.
- A dependency's presence does not prove that the code uses it; absence does not prove that no cryptography is present.
- It does not invoke SNARG-PQ's experimental ML-KEM evaluation feature in a user's project.
- It does not issue, store, or process keys or secrets.

## Implementation constraints

- Use Python standard library only; parse TOML with tomllib on Python 3.11+.
- Prefer lockfile inventory for resolved package versions; clearly label manifest-only findings when no lockfile exists.
- Keep package classification data explicit, versioned, and documented. Avoid claiming exhaustive detection.
- Never read or print secret material.
- Pin action dependencies by immutable commit SHA in examples and test workflows.
- Use least-privilege workflow permissions; the default scanner should need only repository contents read.
- Test positive, negative, missing-lockfile, malformed-TOML, workspace, and duplicate-package cases.

## Marketplace acceptance checklist

- [x] action.yml with clear branding, description, inputs, outputs, and supported runner.
- [x] Scanner with deterministic JSON and Markdown output.
- [x] Unit tests and fixture repositories.
- [x] End-to-end example workflow in this repository.
- [x] CI validates the action and scanner.
- [x] README includes setup, usage, limitations, and security disclosures.
- [x] Apache-2.0 license and [release notes](release-notes-v0.1.0.md).
- [x] Published v0.1.0 tag/release with immutable action reference.
- [x] Marketplace listing copy, categories/search terms, and action branding/icon metadata.
- [x] Marketplace submission and public listing visibility confirmed.
- [x] Released Action install smoke test passed for PQC-only, classical-only, mixed, and classical-policy failure scenarios in the source repository.
- [x] Separate public demo repository populated and independently tested: [Subh10/aegis-pq-marketplace-demo](https://github.com/Subh10/aegis-pq-marketplace-demo).
- [x] Published Subh10/Subh10-aegis-pq@v0.1.0 integration workflow passed in the separate demo repository: [Actions run #47152909696](https://github.com/Subh10/aegis-pq-marketplace-demo/actions/runs/47152909696).
- [x] Review rendered Marketplace listing screenshots: title, icon, short description, version, publisher, tags, security/status disclosure, and the full visible License section (`Apache-2.0. See LICENSE.`) reviewed.
- [x] Verify repository license independently: root `LICENSE` contains Apache License 2.0; GitHub repository metadata reports `license.key=apache-2.0` and `spdx_id=Apache-2.0`.
- [x] Independently inspect the rendered Marketplace Inputs and Outputs sections; names, defaults, descriptions, and limitation notice are visible and consistent with the documented Action interface.
- [x] Independently inspect the rendered Marketplace installation and usage section: purpose statement, workflow YAML, pull-request/push triggers, contents-read permissions, published Action reference, and configuration inputs are visible. Mobile screenshot clips the far-right side of the wide code block; source README remains available for full YAML inspection.

### External demo evidence and scope

The public demo workflow tested the published v0.1.0 Action against three separate Cargo manifest fixtures: PQC-only, classical-only, and mixed dependency sets. It asserted the generated JSON counts and verified the fail-on-classical policy behavior (success for PQC-only; expected failure for classical-only and mixed).

The demo intentionally uses manifest-only fixtures and exercises the Action's Cargo.toml fallback path. It does not perform Cargo dependency resolution, compile the fixture projects, exercise runtime cryptography, or inspect application code. This is an independent-repository Action integration test, not a full real-world Rust build or cryptographic validation.

## Relationship to the cryptographic engine

The Rust ML-KEM work remains a separate evaluation track. Its pinned NIST vector suite and OpenSSL interoperability evidence are useful engineering credibility, but the Marketplace inventory action must not imply that its scan results inherit those test claims. Production cryptographic APIs remain out of scope for this preview.
