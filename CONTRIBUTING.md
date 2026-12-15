# Contributing

Thanks for your interest in SNARG-PQ.

## Before contributing

- Read the README, architecture, threat model, and security policy.
- Keep experimental work in `aegis-pq-research`; crate/package identifiers are retained for compatibility and are not the public product brand.
- Do not introduce custom cryptographic primitives or protocol designs without an approved design review.
- Prefer maintained, independently reviewed implementations of standardized algorithms.

## Development checks

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Pull requests

Explain the motivation, scope, compatibility impact, tests, and security implications. Cryptography-related changes must include algorithm identifiers, parameter sets, references to relevant standards, dependency provenance, test vectors, and a threat-model update where applicable.

Never submit real secrets, private keys, credentials, or customer data.
