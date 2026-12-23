# PostgreSQL Ed25519 Extension Installation and Ownership Security Gate

**Status: design and source audit only. This document does not certify the extension or change runtime privileges.**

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
- The pgrx integration tests prove a positive vector, payload tamper rejection, invalid key/signature length rejection, and least-privilege runtime execution with protected DDL denial. They do **not** yet prove fresh-database installation ownership or upgrade ownership.
- The PostgreSQL 16/17 pgrx workflow now runs the least-privilege runtime test. It still has no fresh-database install/upgrade harness or SBOM publication step.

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
| Bootstrap performs approved extension upgrade | Succeeds |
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
| Extension/function ownership catalog assertions | Partially implemented: test snapshots owner, schema, function owner and ACL before/after runtime DDL attempts; explicit approved-owner manifest assertion remains |
| Runtime negative DDL tests | Implemented in pgrx test; exact-head PG16/17 CI passed |
| Fresh-database install and upgrade tests | Not implemented |
| Least-privilege runtime execution test | Implemented in pgrx test; exact-head PG16/17 CI passed |
| SBOM generation and artifact retention | Not implemented |
| Reproducible package/build comparison | Not implemented |
| Independent security review | Pending |

## Release decision

This gate is **not passed**. The `superuser = true` control-file setting is necessary but insufficient. Do not add the provider to canonical authority migrations, grant runtime roles extension ownership, or describe it as production-approved until all mandatory tests and supply-chain evidence are reviewed on PostgreSQL 16 and 17.

PR #256 remains an experimental provider spike. This document is a dependent security gate, not authorization to merge PR #256 or deploy the extension.
