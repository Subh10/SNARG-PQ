# ML-KEM Integration Evaluation

**Status:** Integrated behind an opt-in evaluation feature; not approved for production.

**Dependency:** `ml-kem = 0.3.4` (exact version), optional; requires Rust 1.87.

**Standard:** NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).

**Evaluation date:** 2026-12-03

## Decision summary

Use the RustCrypto `ml-kem` crate as the first candidate for an implementation spike, subject to the gates below. The exact upstream release inspected for this decision is `0.3.4`. Do not implement ML-KEM primitives in this repository and do not expose a stable public API until conformance, interoperability, dependency, and security reviews are complete.

Candidate: [RustCrypto ml-kem on docs.rs](https://docs.rs/ml-kem/latest/ml_kem/)

The crate documentation describes a pure-Rust implementation of final FIPS 203 and provides ML-KEM-512, ML-KEM-768, and ML-KEM-1024 parameter sets. It also explicitly warns that the implementation has not been independently audited. This warning is a release blocker for any claim of production assurance; it does not by itself prevent a clearly labelled, isolated evaluation.

## Compatibility and dependency controls

- The workspace MSRV has been raised from Rust 1.85 to Rust 1.87 to match the inspected `ml-kem` `0.3.4` manifest. CI now includes an explicit Rust 1.87.0 test job.
- If adoption proceeds, pin `ml-kem = 0.3.4` exactly and commit the generated lockfile. Avoid floating or wildcard dependency versions.
- Review the complete transitive dependency tree, licenses, release provenance, advisories, and upstream maintenance activity before adoption.
- Keep optional features minimal. In particular, do not enable deterministic/hazmat APIs in production builds.
- Enable and test secret zeroization support where compatible with the selected API and threat model.
- Do not assume pure Rust, memory safety, or passing tests proves constant-time behavior or side-channel resistance.

## Initial parameter-set policy

Evaluate ML-KEM-768 first as the proposed general-purpose default, while retaining explicit support evaluation for ML-KEM-512 and ML-KEM-1024. This is a project policy proposal, not a claim that one parameter set is universally optimal. Any application protocol must identify the selected parameter set explicitly and must not silently downgrade.

## Initial implementation spike

The crate is added as an exact, optional dependency with only the `getrandom` and `zeroize` features enabled. The isolated `aegis-pq-core::ml_kem_eval` module exposes a self-test that generates an ML-KEM-768 keypair, encapsulates a shared secret, decapsulates it, and compares the results. It is gated behind `ml-kem-eval`; it is not a stable application API and must not be used as one. CI is configured to exercise this feature on stable and Rust 1.87.0. Execution evidence is required before marking either job as passing.

## Remaining implementation spike

1. Confirm the exact crate release, MSRV, feature flags, source repository, maintainers, license, and transitive dependencies.
2. Add the dependency only to the isolated core implementation module; keep research code and provider integrations separate.
3. Implement a narrow API for key generation, encapsulation, and decapsulation. Do not create a general encryption API: a KEM establishes a shared secret, which must then be used with an appropriate KDF and authenticated symmetric encryption construction.
4. Define versioned byte encodings and strict parsing for public keys, secret keys, and ciphertexts. Reject malformed or non-canonical inputs according to the standard and implementation contract.
5. Add positive and negative tests using official NIST ACVP vectors and applicable independent test vectors.
6. Test round trips, corrupted ciphertext behavior, malformed key encodings, parameter-set mismatches, and error handling without leaking secret material.
7. Add interoperability tests against at least one independent implementation.
8. Add fuzz targets for all public parsing and decoding boundaries.
9. Benchmark key generation, encapsulation, decapsulation, and memory behavior on supported targets.
10. Arrange independent cryptographic review and side-channel assessment before production claims.

## Standards tracking

NIST published FIPS 203 on 2024-08-13 and subsequently posted a planning note (2025-11-17) indicating that an issue had been identified for correction in a future revision. Track the official FIPS 203 publication page and its errata materials. Record the exact revision/errata disposition used by each release.

## Explicit non-goals

- No custom ML-KEM implementation.
- No claim of FIPS 140 validation or certification.
- No claim that using a FIPS-standardized algorithm makes this library or its deployment FIPS validated.
- No production use of this evaluation module until all release gates are met.
- No use of ML-KEM as a standalone data-encryption or digital-signature algorithm.

## Acceptance criteria

The evaluation is complete only when the repository contains:
- A reviewed dependency decision record with exact version and provenance.
- Passing official-vector and negative-input test suites, with test commands and CI evidence.
- Independent interoperability evidence.
- Fuzzing configuration and recorded results.
- Updated threat model, API documentation, and release notes.
- A documented security review disposition and explicit go/no-go decision.

Passing automated tests is necessary but is not sufficient to establish cryptographic security.
