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
- The installation harness is wired into the PostgreSQL 16/17 workflow after the pgrx verifier tests. The later versioned-upgrade and protected-bootstrap checks are also wired into that matrix. On PR #258 exact head `8fc958e096fcb642b38f6a86d2e47a0cfc08d720`, all 8 pull-request workflows completed successfully, including the PostgreSQL 16/17 provider workflow. This validates the implemented isolated bootstrap test, not the end-to-end trusted identity path.
- A versioned `0.1.0 → 0.1.1` migration exists at `extensions/snarg-pq-ed25519/sql/snarg_pq_ed25519--0.1.0--0.1.1.sql`. The PG16/17 harness builds the actual 0.1.0 source baseline, upgrades a real 0.1.0 installation, and separately tests a fresh 0.1.1 installation. These checks passed in the PR #258 exact-head workflow run `51512277075`; the overall PR #258 result was 8/8 green. The CycloneDX 1.6 SBOM job uses pinned `cargo-cyclonedx` 0.5.10 and retains the validated SBOM plus Cargo.lock for 90 days.

## Required ownership model

1. A controlled deployment/bootstrap identity installs and upgrades the extension. The deployment identity is separate from the application runtime identity.
2. The extension object remains owned by the privileged bootstrap identity. The protected verifier function is deliberately transferred to `snarg_identity_owner`, a dedicated NOLOGIN role. Record and assert each object's actual owner from PostgreSQL catalogs; do not assume extension ownership automatically determines every member object's owner.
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
| Bootstrap upgrades actual 0.1.0 installation to 0.1.1 | Passed on PR #258 exact-head PG16/17 workflow |
| Runtime attempts extension upgrade | Denied |
| Reconnect as runtime after denied DDL | Works; no partial catalog changes |

The negative tests must assert the PostgreSQL SQLSTATE and verify that the extension, function definition, owner, schema, and ACLs are unchanged after each denied operation. Do not treat a generic client error or a skipped test as proof of denial.

## Additional identity-owner boundary test and remaining gaps

PR #258's `test-protected-provider-bootstrap.sh` passed on PostgreSQL 16 and 17. It proves the privileged bootstrap role can install the extension in `snarg_provider`, the extension remains bootstrap-owned, the raw verifier function is owned by `snarg_identity_owner`, PUBLIC execution is revoked, and the ordinary runtime and migration login cannot execute the primitive. It also checks that the identity owner cannot update or drop the superuser-owned extension.

This remains an isolated role/privilege test. It does **not** yet prove that the real migration login can assume `snarg_identity_owner` only through a narrowly scoped `SET ROLE` membership; that migrations create the `snarg_identity` schema/tables/functions as that owner; that the migrator loses direct object privileges afterward; or that a `SECURITY DEFINER` trusted-verifier wrapper can invoke the primitive without granting it to runtime. The test creates representative roles independently and does not implement the canonical production role-provisioning migration. Those are explicit next acceptance gates, not passed claims.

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
| Binary verifier vector and malformed-input tests | Passed on current PR #257 head `2068c57` |
| PG16 and PG17 verifier integration | Passed on current PR #257 head `2068c57` |
| Extension/function ownership catalog assertions | Harness asserts extension owner, function owner, and schema against the designated bootstrap-owner manifest; ACL before/after assertions remain covered by the pgrx privilege test |
| Runtime negative DDL tests | Passed in exact-head PG16/17 pgrx tests on `2068c57` |
| Fresh-install harness workflow result | Passed on PG16/17 at exact head `2068c57` (run `51477036120`) |
| Fresh-database installation and owner-manifest test | Passed on PG16/17 at exact head `2068c57` (run `51477036120`) |
| Versioned 0.1.0 → 0.1.1 migration exists | Implemented; migration is included in the extension sql/ directory |
| Bootstrap upgrade from actual 0.1.0 source/database | Passed on PR #258 exact-head PG16/17 workflow |
| Runtime extension-install/update denial | Passed on PG16/17 at exact head `2068c57` (run `51477036120`) |
| Least-privilege runtime execution test | Passed on PG16/17 at exact head `2068c57` (run `51477036120`) |
| SBOM generation and artifact retention | Passed: CycloneDX 1.6, cargo-cyclonedx 0.5.10, artifact retained for 90 days on exact head `2068c57` (run `51477036120`) |
| Reproducible package/build comparison | Not implemented |
| Independent security review | Pending |

| Protected bootstrap schema/function ownership split and PUBLIC revocation | Passed on PR #258 exact-head PG16/17 workflow |
| Runtime and migration-login primitive denial | Passed on PR #258 exact-head PG16/17 workflow |
| SET-only migrator membership and real migration ownership lifecycle | Not implemented/tested |
| SECURITY DEFINER trusted verifier wrapper and runtime isolation | Not implemented/tested |

## Release decision

This gate is **not passed**. The `superuser = true` control-file setting is necessary but insufficient. Do not add the provider to canonical authority migrations, grant runtime roles extension ownership, or describe it as production-approved until all mandatory tests and supply-chain evidence are reviewed on PostgreSQL 16 and 17.

PR #256 remains an experimental provider spike. This document is a dependent security gate, not authorization to merge PR #256 or deploy the extension.
