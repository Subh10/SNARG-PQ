# SNARG-PQ PostgreSQL Ed25519 provider spike

**Status: experimental; not approved for production or canonical authority migrations.**

This is an independently versioned pgrx workspace. It is intentionally excluded
from the root SNARG-PQ workspace so its Rust toolchain and pgrx build
requirements cannot silently raise the platform's Rust 1.87 MSRV or weaken
root workspace lint policy.

## Scope

The extension exposes one SQL function:

`snarg_pq_verify_tenant_assertion_v1(payload bytea, public_key bytea, signature bytea) returns boolean`

It delegates all envelope parsing and Ed25519 verification to the shared
snarg-pq-core::tenant_assertion_v1 implementation. The signed message is the
exact 29-byte domain prefix followed by the original payload bytes. Invalid
payloads, public keys, or signatures return false; parser and crypto details
are not surfaced as SQL errors.

The extension has no key-generation API, accepts no private key material, and
does not issue challenges, establish identity, authorize operations, or create
protected transaction bindings.

## Toolchain and PostgreSQL targets

- Rust 1.99.1, pinned in this directory's rust-toolchain.toml.
- pgrx 0.20.0 and matching PostgreSQL extension tooling.
- PostgreSQL 16 and 17 feature targets.

Install the matching tool:

```sh
cargo install cargo-pgrx --version 0.20.0 --locked
cargo pgrx init --pg16 download --pg17 download
```

Select one PostgreSQL target at a time:

```sh
cargo pgrx test --features pg16
cargo pgrx test --no-default-features --features pg17
```

The generated extension artifacts must be installed only by a controlled
deployment/bootstrap identity. Application runtime identities must not receive
CREATE on the database, extension-management privileges, or ownership of
the extension's schema/functions.

## Acceptance status and remaining work

The current exact PR head `82d4c972c78475aa861023cb718f0a29f8a1c760` passed the PostgreSQL 16 and 17 pgrx verifier suites and fresh-database installation/ownership/runtime-restriction harness. The workflow also generated and validated a CycloneDX 1.6 SBOM with pinned `cargo-cyclonedx` 0.5.10 and retained it with `Cargo.lock` as a 90-day artifact (workflow run `51470233947`).

Still required before this provider can be considered for production:

1. Add a genuine versioned extension upgrade path and prove bootstrap upgrade success from an installed prior version; no upgrade SQL path exists yet.
2. Compare clean-runner builds and document whether normalized package metadata and binary hashes are reproducible; do not claim bit-for-bit reproducibility until measured.
3. Review generated SQL, exported symbols, build artifacts, panic behavior, the complete transitive/native dependency graph, and the dependency advisory/CVE ownership process.
4. Obtain independent security review and resolve findings.

Until those gates pass, this spike is not a selected production provider.

The dedicated pull-request workflow is
`.github/workflows/tenant-assertion-pgrx.yml`; it builds and runs the SQL tests
independently on PostgreSQL 16 and 17. Pull-request jobs check out the exact PR
head commit (rather than GitHub's synthetic merge ref). The successful
PostgreSQL 16 job publishes the generated Cargo.lock through a separate, dependent
job. Build and test jobs receive only read access; the isolated publication job
alone receives `contents: write`, and it does not execute repository build scripts.
The publication job fetches and rebases onto the latest PR branch tip before pushing.
The PostgreSQL 17 job independently verifies the same resolved dependency
graph. The workflow also runs the fresh-database installation/ownership harness
after the pgrx test suite on each PostgreSQL version. A real bootstrap upgrade path, reproducible-build comparison, and independent
review remain outstanding. SBOM generation and 90-day artifact retention
passed on exact head `86e8ea3` (workflow run `51470233947`). The workflow also
re-runs when its own YAML changes, so changes to the gate definition are
covered by pull-request CI.
