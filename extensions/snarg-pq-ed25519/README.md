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

## Bootstrap privilege boundary

After a controlled superuser installs the extension, apply
`sql/runtime_privilege_hardening.sql` before any application runtime is started.
It revokes direct execution of the low-level caller-key verifier from PUBLIC.
The application runtime must not own the extension or function, must not be a
superuser, and must not have database CREATE privilege. A future trusted-verifier
wrapper may invoke the primitive only through a separately reviewed,
least-privilege boundary. The PostgreSQL integration suite checks these catalog
privileges after applying the hardening script; this is a test fixture, not a
production grant or deployment operation.

## Acceptance still required

1. Build and execute the pgrx integration tests against PostgreSQL 16 and 17.
2. Confirm the extension and shared core resolve to the exact pinned
   aws-lc-rs = 1.18.1 dependency; commit the generated Cargo.lock and capture
   an SBOM before treating the provider as reproducible.
3. Verify the 199-byte positive vector and one-byte tamper rejection through
   SQL on both PostgreSQL versions.
4. Prove install/upgrade ownership and runtime inability to replace or unload
   extension objects.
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
graph. Review the resulting lockfile commit and confirm both jobs pass on the
updated head before considering this gate closed.
