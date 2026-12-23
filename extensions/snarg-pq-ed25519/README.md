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

## Acceptance still required

1. Build and execute the pgrx integration tests against PostgreSQL 16 and 17.
2. Confirm the extension and shared core resolve to the exact pinned
   aws-lc-rs = 1.18.1 dependency; keep the generated Cargo.lock committed.
   The PR workflow generates a CycloneDX 1.6 SBOM using pinned
   cargo-cyclonedx 0.5.10 with verbose generator diagnostics and retains it with the lockfile as a 90-day artifact.
3. Verify the 199-byte positive vector and one-byte tamper rejection through
   SQL on both PostgreSQL versions.
4. Run `tests/test-extension-installation.sh pg16 pg16` or
   `tests/test-extension-installation.sh pg17 pg17` to prove fresh-database
   bootstrap ownership and runtime install/update restrictions. A positive
   bootstrap upgrade test still requires a versioned upgrade SQL path.
5. Review the generated SQL, exported symbols, build artifacts, panic behavior,
   and dependency update/CVE process.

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
review remain outstanding. SBOM generation and artifact retention are wired
into the workflow but are not considered complete until a successful run on
the current PR head produces and validates the artifact. Review the resulting lockfile commit and confirm both
PostgreSQL jobs pass on the updated head before considering this gate closed.
