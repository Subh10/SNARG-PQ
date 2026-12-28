# SNARG-PQ PostgreSQL Ed25519 provider spike

**Status: experimental; not approved for production or canonical authority migrations.**

This is an independently versioned pgrx workspace. It is intentionally excluded
from the root SNARG-PQ workspace so its Rust toolchain and pgrx build
requirements cannot silently raise the platform's Rust 1.87 MSRV or weaken
root workspace lint policy.

## Scope

The extension exposes these SQL functions:

- `snarg_pq_verify_tenant_assertion_v1(payload bytea, public_key bytea, signature bytea) returns boolean` — low-level cryptographic primitive; never grant to application runtime roles.
- `snarg_pq_tenant_assertion_v1_scope(payload bytea) returns text[]` — strict parser returning `[issuer, key_id, audience]` from the exact signed payload, or NULL for malformed input. These values are untrusted lookup selectors only; this helper does not authenticate them.
- `snarg_pq_tenant_assertion_v1_claims(payload bytea) returns text[]` — strict shared-core parser exposing all 14 signed fields in fixed order; unsigned integers are decimal strings and byte arrays are lowercase hex. This is still untrusted parse output; a protected verifier must authenticate the exact original bytes before trusting any claim. Never grant this helper to application runtime roles.
- `snarg_pq_ed25519_provider_version() returns text`

The verifier delegates all envelope parsing and Ed25519 verification to the
shared `snarg-pq-core::tenant_assertion_v1` implementation. The signed message
is the exact 29-byte domain prefix followed by the original payload bytes.
Invalid payloads, public keys, or signatures return false; parser and crypto
details are not surfaced as SQL errors.

The metadata function returns the compiled extension version. It was introduced
in 0.1.1 and is added to an existing 0.1.0 installation by the versioned
`sql/snarg_pq_ed25519--0.1.0--0.1.1.sql` migration.


The scope parser is deliberately separate from trust resolution. A future protected verifier must use its output only to query the immutable registry, obtain the registered key internally, verify the original payload bytes, and keep the registry lock through the surrounding transaction. This parser alone does not perform that operation and does not close the trusted-verification gate.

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

The last fully green exact PR head before the upgrade-path change was
`2a8c82d81de1f224bb866d4b3274f0222cb9500e`. All eight pull-request workflows
completed successfully on that exact head (dedicated provider workflow run
`51484444170`). PostgreSQL 16 and 17 verifier integration tests, generated SQL
inspection, and fresh-database installation/ownership/runtime-restriction
checks passed. The workflow also generated and validated a CycloneDX 1.6 SBOM
with pinned `cargo-cyclonedx` 0.5.10 and retained it with Cargo.lock as a
90-day artifact.

The current change adds a real versioned migration and extends the PG16/PG17
installation harness. It also adds
`tests/production_identity_acceptance.rs`, invoked by
`tests/test-protected-provider-bootstrap.sh`. After operator-installing the
native provider and applying candidate production migrations 0001-0003, the
test generates an ephemeral Ed25519 key, enrolls its public key, issues a
digest-only challenge inside a live transaction, signs the dynamically
constructed full Tenant Assertion v1 payload, and invokes the production
SECURITY DEFINER verifier as a restricted runtime role. It checks invalid
signatures, tampering, tenant/subject/issuer/audience/scope mismatches,
concurrent challenge lock contention, committed replay, rollback of verified
challenge state, minimized result columns, and denial of direct runtime access
to challenge, resolver, parser, and raw-verifier functions. The SQLx migration
ownership test still uses stubs and is not counted as cryptographic acceptance.
 It archives the actual 0.1.0 source commit
`3df14c6f2ddbda6580f1275a54c84c003659a9a0`, builds and installs that version,
creates a database with extension version 0.1.0, installs the 0.1.1 binary and
migration, and runs `ALTER EXTENSION ... UPDATE TO '0.1.1'`. It then checks
the resulting extension version, metadata function result, extension/function
owners, runtime execution, runtime update denial, and a separate fresh 0.1.1
installation. **The provider-backed production verifier harness and upgrade/fresh-install checks are not yet verified green on the current PR head.**

Still required before this provider can be considered for production:

1. Pass the real 0.1.0-to-0.1.1 upgrade and fresh-install harness on PostgreSQL
   16 and 17 at the same exact PR head.
2. Compare clean-runner builds and document whether normalized package metadata
   and binary hashes are reproducible; do not claim bit-for-bit reproducibility
   until measured.
3. Review generated SQL, exported symbols, build artifacts, panic behavior,
   the complete transitive/native dependency graph, and the dependency
   advisory/CVE ownership process.
4. Obtain independent security review and resolve findings.

Until those gates pass, this spike is not a selected production provider.

The dedicated pull-request workflow is
`.github/workflows/tenant-assertion-pgrx.yml`; it builds and runs the SQL tests
independently on PostgreSQL 16 and 17. Pull-request jobs check out the exact PR
head commit with full history so the test can build the historical 0.1.0
baseline. The successful PostgreSQL 16 job publishes the generated Cargo.lock
through a separate, dependent job. Build and test jobs receive only read
access; the isolated publication job alone receives `contents: write`, and it
does not execute repository build scripts. The publication job fetches and
rebases onto the latest PR branch tip before pushing. The PostgreSQL 17 job
independently verifies the same resolved dependency graph. The workflow also
runs the versioned upgrade, fresh-install ownership, and runtime-restriction
harness after the pgrx verifier tests on each PostgreSQL version. The workflow
re-runs when its own YAML changes, so changes to the gate definition are
covered by pull-request CI.
