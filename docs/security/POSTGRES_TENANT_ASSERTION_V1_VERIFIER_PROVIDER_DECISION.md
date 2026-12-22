# PostgreSQL Tenant Assertion v1 Verifier Provider Decision

**Status:** blocking architecture decision; no verifier implementation or runtime grant is approved by this record.  
**Scope:** canonical PostgreSQL 16/17 shared-pool profile and the binary Tenant Assertion v1 protocol.

## 1. Verified protocol facts

The Rust reference implementation is `crates/snarg-pq-core/src/tenant_assertion_v1.rs` on the transaction-bound identity prototype branch.

- Payload magic: eight bytes `SNARGTID`.
- Version and algorithm bytes: `1, 1` (Ed25519).
- Strings are length-prefixed with unsigned big-endian u16 lengths, in this order: tenant ID, subject ID, issuer, audience, key ID, operation scope.
- Actor type is one byte immediately after subject ID; accepted values are 1 through 3.
- Issued-at and expires-at are unsigned big-endian u64 values; lifetime is positive and at most 60 seconds.
- Backend PID is unsigned big-endian u32; transaction ID is unsigned big-endian u64.
- The fixed tail is nonce (32 bytes), membership version (u64), decision ID (16 bytes).
- The maximum payload length is 939 bytes.
- Signature input is the exact original payload bytes prefixed by the 29-byte domain `SNARG-PQ/TENANT-ASSERTION/v1\0`. Do not parse and re-encode before signature verification.
- The committed positive vector is 199 bytes and is verified by the Rust `aws-lc-rs` Ed25519 implementation.

The canonical SQL implementation must be tested against this exact vector and negative vectors. A JSON/JSONB representation is not wire-compatible.

## 2. Provider constraint

PostgreSQL 16/17 does not expose a core SQL Ed25519 verification function. The canonical migration currently has no approved cryptographic extension dependency. The experimental PR #179 verifier calls `pgsodium.crypto_sign_verify_detached`; that prototype is explicitly not an approved production provider and must not be copied into the canonical migration.

The Rust crate's use of AWS-LC proves application-side verification only. It does not make AWS-LC callable from PostgreSQL. Therefore, no SQL verifier can be claimed until a concrete, deployable provider is selected and its installation, ownership, upgrade, and runtime privilege model are tested.

## 3. Candidate requiring a separate spike

Evaluate a narrowly scoped PostgreSQL extension implemented in Rust (for example, a pgrx-based extension) that delegates Ed25519 verification to the same pinned AWS-LC implementation used by the Rust reference crate.

This is a candidate, not an approved choice. The spike must establish:

1. Compatibility with PostgreSQL 16 and 17 and the project's supported Linux deployment targets.
2. Reproducible, pinned builds and a documented SBOM / dependency provenance.
3. A minimal SQL surface accepting only public key, exact message bytes, and signature; no key generation or private-key operations inside PostgreSQL.
4. Constant-time and malformed-input behavior inherited from a maintained cryptographic provider, with explicit error handling and no secret-dependent SQL errors.
5. Extension installation by a separately controlled deployment/bootstrap role; no superuser or extension-management privilege for application roles.
6. Fixed ownership and search-path behavior for every SECURITY DEFINER wrapper.
7. Test vectors identical to the Rust crate, plus malformed key/signature, tampering, and fuzz tests.
8. A clear policy for provider upgrades, CVEs, binary compatibility, and emergency disablement.

Alternative providers may be considered only with equivalent evidence. Do not silently fall back to pgsodium or OpenSSL command-line calls.

## 4. Required identity transaction design (still unimplemented)

After a provider passes the spike, implement the verifier as a protected canonical component. At minimum:

- A trust-anchor registry containing issuer, key ID, public key, validity interval, and revocation state; writes restricted to an administrative provisioning path.
- A cryptographically random, one-time challenge created inside an explicit top-level transaction and bound to `pg_backend_pid()` and `pg_current_xact_id()`.
- Assertion verification over the exact original binary payload and domain-separated signature input.
- Atomic challenge consumption with a conditional update; concurrent replay attempts must have exactly one winner.
- A verifier-owned binding keyed by backend PID and top-level transaction ID, containing canonical principal and tenant references, actor class, exact operation scope, key ID, decision ID, and the observed tenant authorization epoch.
- A binding accessor callable only by controlled canonical authority functions. No direct table grants.
- Rollback-safe cleanup: challenge consumption and binding insertion must roll back with the caller's transaction; no stale binding may survive transaction end or backend reuse.
- Explicit handling of the v1 `membership_version` field. It may represent the canonical tenant `authorization_epoch` only if the broker reads that value from canonical authority and the authority function rechecks it under the required lock set. It is not an individual membership-row version. Otherwise reject the assertion or define a future wire version; do not silently reinterpret it.

No runtime table privileges are granted by this design.

## 5. Acceptance gates before authority integration

Run the real SQL entry point on PostgreSQL 16 and 17 under non-owner, non-superuser, non-`BYPASSRLS` roles. Include:

- Rust positive vector and exact signature verification.
- Invalid magic, version, algorithm, actor, UTF-8, lengths, timestamps, trailing bytes, signature length, key length, signature, and payload tampering.
- Wrong audience, unknown/revoked key, expired/future assertion, wrong backend, wrong transaction, wrong nonce, and stale authorization epoch.
- Two concurrent attempts to consume one challenge; exactly one succeeds.
- Rollback after challenge consumption and after binding insertion; retry behavior must be explicitly specified and tested.
- Backend reuse, connection pool reuse, transaction-pooling mode, cancellation, statement timeout, and top-level transaction boundaries.
- Least-privilege execution and proof that runtime roles cannot read or modify trust anchors, challenges, or bindings.
- End-to-end verifier → protected binding → canonical authority decision, using the PR #252/#253 lock order and real transaction-bound identity. Administrative fixture insertion is not acceptable evidence.

Only after these tests pass may the project add narrow controlled authority functions. Direct authority table DML remains revoked.

## 6. Current status

- Binary wire contract: reconciled against the Rust source and 199-byte positive vector.
- PostgreSQL Ed25519 provider: **not selected**.
- Canonical challenge, verifier, binding, and authority API: **not implemented**.
- PostgreSQL 16/17 integration evidence for this path: **none**.
- Runtime grants: **must remain absent**.
- PR #255: keep draft and unmerged.


## 7. Repository feasibility and CI gap (2026-12-23)

A repository-level feasibility pass found:

- The Rust workspace uses edition 2024 / Rust 1.87 and sets workspace `unsafe_code = "forbid"`.
- The existing `snarg-pq-core` already pins `aws-lc-rs = 1.18.1` behind the `tenant-assertion-v1` feature, so the reference verifier dependency is available to a dedicated Rust component without introducing a second crypto library.
- The workspace currently has no PostgreSQL extension crate, no pgrx dependency, and no pgrx-specific build/release workflow. Repository search also found no PostgreSQL 17 CI service declaration.
- The current PostgreSQL contract job in `.github/workflows/ci.yml` provisions PostgreSQL 16 only. Therefore PostgreSQL 17 compatibility is not currently established by the main CI workflow.

These facts mean the proposed extension is a new deployable component, not a small SQL migration change. Before implementation, the spike must explicitly resolve pgrx/toolchain compatibility with the workspace's Rust/MSRV policy and `unsafe_code = "forbid"`, extension packaging/install ownership, and PG16/PG17 build/test coverage. Do not weaken the workspace unsafe-code policy merely to make the prototype compile. If a separate extension crate requires a narrowly scoped lint exception, that exception needs security review and must not spread to the application workspace.

### Immediate spike exit criteria

1. A minimal extension crate builds independently against both PostgreSQL 16 and 17 using the supported Rust toolchain.
2. The extension's dependency graph reuses the pinned AWS-LC version and has a reproducible lockfile/build artifact.
3. A SQL function verifies the exact 199-byte Rust vector and rejects a one-byte tamper; no private key material is present in PostgreSQL.
4. Extension install and upgrade are performed by a controlled deployment identity, while runtime identities cannot create, replace, or unload extension objects.
5. CI runs the same vector tests on both PostgreSQL major versions.

Until all five pass, the provider remains an unresolved blocker and no canonical SQL verifier should be authored against an assumed function signature.


## 8. pgrx toolchain compatibility finding (2026-12-23)

The pgrx feasibility check resolves the immediate MSRV question:

- pgrx 0.19 documents a Rust 1.96 minimum in current packaging guidance; its framework supports PostgreSQL 13–18.
- pgrx 0.20.0 raises the minimum to Rust 1.99.1 and drops PostgreSQL 13/14, while retaining PostgreSQL 15–18 support. Its migration guide explicitly requires updating the Rust toolchain and matching `cargo-pgrx` to the pgrx release.
- The root SNARG-PQ workspace remains Rust 1.87 with `unsafe_code = "forbid"`. Adding pgrx 0.20 as a root workspace dependency would violate the declared MSRV. The framework's lack of an MSRV policy is also a maintenance risk if the extension shares the root toolchain.

### Recommended spike layout (not yet implemented)

Use a separately versioned extension workspace under `extensions/snarg-pq-ed25519/`, with its own pinned `rust-toolchain.toml`, Cargo lockfile, and exact matching `cargo-pgrx`/pgrx versions. Keep it outside the root workspace member list and do not change the root MSRV or unsafe-code lint. Pin the extension toolchain to at least Rust 1.99.1 if selecting pgrx 0.20.0; validate that exact toolchain in CI before committing to the provider. Build PostgreSQL 16 and 17 explicitly, even though pgrx supports a wider major-version range.

The extension should expose only a narrow Ed25519 verification function over caller-supplied public-key/message/signature bytes. It must not generate keys or accept private key material. Reuse the exact AWS-LC version and test vectors used by the Rust reference implementation. The extension's install artifacts must be provisioned separately from application deployment, with runtime roles unable to install, replace, or drop the extension.

This resolves the architecture question only at the toolchain/layout level. It does **not** establish that the pgrx/AWS-LC combination builds, links, packages, or passes the PG16/17 vector tests. Those remain mandatory spike evidence. If the isolated toolchain or reproducible packaging cannot be maintained, stop and reassess a non-pgrx provider rather than weakening the root workspace policy.

### Evidence reviewed

- pgrx 0.20.0 migration guide: Rust 1.99.1 minimum, toolchain update, and PostgreSQL 13/14 removal.
- pgrx 0.20.0 crate documentation: PostgreSQL 15–18 support.
- pgrx 0.19 packaging guidance: Rust 1.96 minimum.

