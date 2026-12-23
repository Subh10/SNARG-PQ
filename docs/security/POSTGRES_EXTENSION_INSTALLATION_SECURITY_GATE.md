# PostgreSQL Ed25519 Extension Installation and Ownership Security Gate

**Status: partial implementation and source audit. This document does not certify the extension or approve production use.**

## Scope

This gate applies to the experimental `extensions/snarg-pq-ed25519` pgrx provider on PostgreSQL 16 and 17. It must pass before the provider is considered for a canonical authority migration or production deployment.

The extension exposes only:

```sql
snarg_pq_verify_tenant_assertion_v1(payload bytea, public_key bytea, signature bytea)
RETURNS boolean
```

It does not establish identity, create a protected transaction binding, or make an authorization decision.

## Source-audit observations

- The extension control file sets `superuser = true`. This is a useful installation gate: PostgreSQL requires a superuser to run `CREATE EXTENSION`.
- The control file also sets `relocatable = true`. Installation schema selection and function qualification must therefore be explicit in deployment instructions and tests.
- The SQL-callable verifier is declared `STRICT`, `IMMUTABLE`, and `PARALLEL SAFE`; it accepts payload, public key, and signature bytes only.
- The verifier source delegates parsing and signature verification to the shared `snarg-pq-core` implementation. It does not accept private-key material.
- The pgrx integration tests prove a positive vector, payload tamper rejection, invalid key/signature length rejection, and least-privilege runtime execution with protected DDL denial.
- `tests/test-extension-installation.sh` adds a separate fresh-database path: it installs as a designated superuser bootstrap role, asserts extension/function ownership and schema against a literal manifest, grants only schema `USAGE` and function `EXECUTE`, and verifies that the runtime role can execute the known vector but cannot install the superuser-only extension in a separate database or issue an extension update.
- The installation harness is wired into the PostgreSQL 16/17 workflow after the pgrx verifier tests. On PR head `3e314ce7e48dc97708a8b0e886a3c7f7f9506035`, both PostgreSQL 16 and 17 verifier and fresh-install ownership/runtime-restriction jobs completed successfully (workflow run 51442987847).
- A successful bootstrap upgrade from an older installed extension version is **not** yet tested; the repository has no versioned upgrade path at this point. A CycloneDX 1.6 SBOM job using pinned `cargo-cyclonedx` 0.5.10 has now been added; artifact generation and retention remain pending successful execution on the updated PR head.

## Required ownership model

1. A controlled deployment/bootstrap identity installs and upgrades the extension. The deployment identity is separate from the application runtime identity.
2. The extension and every generated SQL object are owned by the designated installation owner. Record the actual owner from PostgreSQL catalogs; do not infer it from the control file.
3. The runtime role receives only the minimum schema `USAGE` and function `EXECUTE` grants required by the application.
4. The runtime role must not be a superuser, database owner, extension owner, schema owner, or member of any role that can assume those privileges.
5. The runtime role must not receive database `CREATE`, schema `CREATE`, extension-management, or object-owner privileges.
6. The runtime role must not be able to replace, alter, drop, relocate, or upgrade the extension or its verifier function.
7. Installation and upgrade must fail closed if ownership, schema, or grants differ from the approved deployment manifest.

## Mandatory PostgreSQL 16/17 test matrix

Run these tests against a fresh database for each PostgreSQL version, using distinct bootstrap and runtime credentials.

| Test | Expected result |
|---|---|
| Bootstrap identity installs extension | Succeeds |
| Catalog query records extension owner, schema, function owner and ACL | Matches explicit deployment manifest |
| Runtime calls verifier with approved schema-qualified function | Succeeds when granted |
| Runtime runs `CREATE EXTENSION` in a fresh database | Denied |
| Runtime runs `CREATE OR REPLACE FUNCTION` for verifier signature | Denied |
| Runtime runs `ALTER FUNCTION` / `DROP FUNCTION` | Denied |
| Runtime runs `ALTER EXTENSION` / `DROP EXTENSION` | Denied |
| Runtime creates objects in extension schema | Denied |
| Runtime changes extension owner or schema | Denied |
| Bootstrap performs approved extension upgrade | Succeeds (pending a real versioned upgrade path) |
| Runtime attempts extension upgrade | Denied |
| Reconnect as runtime after denied DDL | Works; no partial catalog changes |

The negative tests must assert the PostgreSQL SQLSTATE and verify that the extension, function definition, owner, schema, and ACLs are unchanged after each denied operation. Do not treat a generic client error or a skipped test as proof of denial.

## Required reproducible-build and supply-chain evidence

- Build the extension from the committed `Cargo.lock` with `--locked` for both PostgreSQL targets.
- Generate an SPDX or CycloneDX SBOM from the exact locked dependency graph; record generator name/version and the source commit.
- Preserve the SBOM and build metadata as workflow artifacts with a documented retention period.
- Verify that the extension's resolved `aws-lc-rs` version is the intended pinned version and review the complete transitive dependency graph, including native build dependencies.
- Record Rust, cargo-pgrx, pgrx, PostgreSQL, OS image, compiler, and linker versions.
- Rebuild from a clean runner and compare normalized package metadata and binary hashes where deterministic builds are supported. Explain any nondeterministic sections rather than claiming bit-for-bit reproducibility.
- Establish an owner for dependency advisories, CVE triage, lockfile updates, and rebuild/release cadence.

## Current gate status

| Gate | Status |
|---|---|
| Superuser-only extension install flag present | Source-confirmed |
| Binary verifier vector and malformed-input tests | CI passed on PR #256 head at review time |
| PG16 and PG17 verifier integration | CI passed on PR #256 head at review time |
| Extension/function ownership catalog assertions | Harness asserts extension owner, function owner, and schema against the designated bootstrap-owner manifest; ACL before/after assertions remain covered by the pgrx privilege test |
| Runtime negative DDL tests | Implemented in pgrx test; exact-head PG16/17 CI passed for prior code head |
| Fresh-install harness workflow result | Passed on PG16/17 at head `3e314ce`; rerun required after subsequent workflow changes |
| Fresh-database installation and owner-manifest test | Passed on PG16/17 at head `3e314ce`; rerun required after subsequent workflow changes |
| Bootstrap upgrade from a previous extension version | Pending: no versioned upgrade SQL path or positive upgrade test yet |
| Runtime extension-install/update denial | Passed on PG16/17 at head `3e314ce`; rerun required after subsequent workflow changes |
| Least-privilege runtime execution test | Implemented in pgrx test; exact-head PG16/17 CI passed |
| SBOM generation and artifact retention | Workflow step added (CycloneDX 1.6, cargo-cyclonedx 0.5.10, 90-day artifact); current-head run pending |
| Reproducible package/build comparison | Not implemented |
| Independent security review | Pending |

## Release decision

This gate is **not passed**. The `superuser = true` control-file setting is necessary but insufficient. Do not add the provider to canonical authority migrations, grant runtime roles extension ownership, or describe it as production-approved until all mandatory tests and supply-chain evidence are reviewed on PostgreSQL 16 and 17.

PR #256 remains an experimental provider spike. This document is a dependent security gate, not authorization to merge PR #256 or deploy the extension.
