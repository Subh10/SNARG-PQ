# AEGIS-PQ Rust PQC Inventory v0.1.0 — Developer Preview

## Overview

The first public developer-preview milestone packages AEGIS-PQ's Rust post-quantum cryptography dependency inventory as a GitHub Actions composite Action.

## Included

- Inventory recognized post-quantum cryptography dependency package names in Rust Cargo workspaces.
- Identify a deliberately limited set of selected classical public-key cryptography dependencies for migration review.
- Prefer resolved dependencies from `Cargo.lock`; fall back to workspace manifests when a lockfile is unavailable.
- Emit a Markdown job summary and a machine-readable JSON report.
- Expose report path and PQC/classical entry counts as Action outputs.
- Optional `fail-on-classical` policy gate.
- Python standard-library implementation and automated tests.

## Validation evidence

- Marketplace Action end-to-end workflow passed on commit `2931937555430001070cf3a46f05a544885c9515`.
- Rust stable and minimum supported Rust 1.87 CI passed on the immediately preceding source commit.
- ML-KEM-768 evaluation corpus: 80 pinned NIST ACVP-Server FIPS 203 sample cases passed.
- OpenSSL 3.5.10 interoperability harness matched 25 encapsulation and 10 decapsulation vector outputs byte-for-byte.

The crypto evidence is separate from the dependency inventory Action. These results do not establish ACVP validation, FIPS 140 validation, certification, or an independent security audit.

## Limitations

The inventory is heuristic and based on package names. It does not establish runtime use, algorithm configuration, cryptographic correctness, quantum safety, or vulnerability. A positive or negative result is not a security verdict.

The ML-KEM integration remains an evaluation track, not a stable production cryptographic API. Do not use this preview as a production cryptographic service or to protect real data.

## Compatibility

- GitHub Actions composite Action
- Ubuntu runner with Python 3.11+
- Rust workspace input

## License

Apache-2.0. See [LICENSE](../LICENSE).
