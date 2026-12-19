# AEGIS-PQ Integrate: HKDF-SHA-256 API design

Status: implementation in draft PR #2; pending CI and review  
Parent baseline: ML-KEM-768 API foundation on `feat/aegis-pq-integrate-ml-kem-foundation`  
Standard: HKDF as specified by RFC 5869, using SHA-256

## Goal

Derive purpose-specific key material from an ML-KEM-768 shared secret using a reviewed, standard HKDF implementation. Keep key derivation separate from ML-KEM and do not introduce a custom KDF or encryption primitive.

## Proposed API boundary

- Add an opt-in `hkdf-api` feature; default workspace builds remain unchanged.
- Gate the feature on `ml-kem-api` and reviewed HKDF/SHA-256 dependencies.
- Provide a fixed 32-byte derivation operation: `derive_key(secret, salt, context) -> Result<MlKem768DerivedKey, MlKemKdfError>`.
- `MlKem768DerivedKey` owns a zeroizing 32-byte array. It must not implement `Debug`, `Clone`, `Copy`, or public byte serialization.
- Expose derived bytes only through a closure-scoped borrow, matching the existing shared-secret wrapper.
- Require non-empty, caller-defined `context` for protocol/context domain separation. Treat `salt` as public input; applications may transmit it with the encapsulation ciphertext.
- Bound both caller-supplied salt and context to 1024 bytes. The fixed 32-byte output is below HKDF-SHA-256's RFC 5869 limit of 8160 bytes.
- Require the calling protocol to encode structured context unambiguously; do not silently invent a default salt or application context.

## Cryptographic composition

1. ML-KEM-768 produces a shared secret; it does not authenticate the sender or ciphertext.
2. HKDF-SHA-256 derives purpose-specific key material from that secret.
3. The caller must use a separately reviewed authenticated-encryption construction and a protocol that binds identities, roles, algorithms, transcript/context, and replay protections as appropriate.
4. A successful derivation is not evidence that a peer is authenticated or that a protocol is secure.

## Secret handling requirements

- Do not expose the ML-KEM shared secret as an ordinary `Vec<u8>` or public byte array.
- Avoid unnecessary intermediate copies. Review the selected HKDF crate's handling and lifetime of its extracted PRK and internal HMAC state before claiming zeroization.
- Store the derived output in a zeroizing owner; document that callers can still deliberately copy bytes borrowed inside the closure.
- Do not log secrets, derived key bytes, or secret-bearing error/debug output.
- Do not claim that zeroization eliminates memory remanence, compiler copies, crash-dump exposure, or process-memory disclosure.
- Keep key storage, rotation, serialization, and KMS/HSM integration out of this increment.

## Error and input policy

- Return a narrow error for invalid output length and HKDF expansion failure; do not include secret input in errors.
- Bound or explicitly document accepted `salt` and `info` sizes to avoid unbounded caller-controlled allocations or work.
- Do not treat empty or attacker-controlled `info` as an acceptable protocol default.
- Keep API semantics explicit about which inputs are public and which are secret.

## Required tests before implementation is accepted

- RFC 5869 SHA-256 test vectors, including extract-and-expand behavior.
- Deterministic test proving different `info` values derive different outputs.
- Deterministic test proving different salts derive different outputs.
- Context and salt boundary tests, including empty context and values exceeding the 1024-byte API limits.
- End-to-end ML-KEM round trip followed by matching HKDF derivation on both sides.
- Compile-time/API-surface checks that `DerivedKey` is not `Clone`, `Copy`, or `Debug`.
- Feature-isolation checks proving default builds do not enable ML-KEM/HKDF.
- Workspace formatting, Clippy, tests, MSRV 1.87, NIST sample-vector, and OpenSSL interoperability regressions.

## Explicit non-goals

- No custom KDF, AEAD, encryption/decryption API, wire protocol, TLS integration, or key exchange protocol.
- No automatic key confirmation, peer authentication, or sender authentication.
- No serialization, persistence, rotation, HSM/KMS integration, or production-readiness claim.
- No FIPS 140 validation, ACVP validation, certification, side-channel assessment, or independent security audit.

## Implementation review findings (upstream source inspection)

The current RustCrypto HKDF source inspected during planning exposes an `Hkdf` state that derives `Clone` and `Debug`, internally clones HMAC state during expansion, and materializes PRK/output blocks as digest output buffers. The inspected `hkdf` manifest does not expose a crate-level `zeroize` feature. The companion HMAC source has an optional `zeroize` feature, but this alone does not establish that every HKDF intermediate is erased.

This is not a reason to reject HKDF or substitute a custom implementation. It is a concrete implementation gate: pin the intended HKDF/HMAC/SHA-256 versions, verify which transitive zeroization features can be enabled, inspect the exact tagged source, and document residual limitations. Do not claim complete zeroization of HKDF internals. The implementation may proceed only with a clearly bounded and reviewed secret-handling story.

## Dependency compatibility findings (source tags inspected)

- `hkdf 0.13.0` and `hmac 0.13.0` declare Rust 1.85, so their declared MSRV is compatible with this workspace's Rust 1.87 baseline.
- `sha2 0.11.0` declares Rust 1.85 and exposes a `zeroize` feature. Later `sha2 0.11.1` and `0.11.2` tags inspected declare Rust 1.88, so a Rust 1.87-compatible integration would need an exact `=0.11.0` pin (and a lockfile-resolved dependency graph), not a floating `0.11` requirement.
- The released `hmac 0.13.0` tag has a `zeroize` feature forwarding to `digest/zeroize`, but its tagged `src/lib.rs` does not contain the `ZeroizeOnDrop` implementation visible on the repository's current default branch. Do not infer released-crate behavior from default-branch source.
- The `hkdf 0.13.0` tagged implementation derives `Clone` and `Debug` for its internal HKDF state, clones HMAC state during expansion, and materializes intermediate digest outputs. The public API wrapper can hide these traits, but that does not itself erase internal copies or temporary outputs.
- SHA-256's tagged `sha2 0.11.0` core has a conditional `Drop` implementation that zeroizes its internal state when the `zeroize` feature is enabled. That is useful but insufficient evidence for complete HMAC/HKDF intermediate erasure.

**Decision:** dependency MSRV compatibility is feasible with exact pins, but the tagged HKDF/HMAC implementation does not yet provide a sufficiently clear end-to-end zeroization story. Do not implement the integration by simply wrapping the final output. First determine whether a narrowly scoped adapter can explicitly zeroize the PRK and every caller-owned intermediate while honestly documenting backend-internal limits; otherwise seek an established implementation with demonstrable lifecycle guarantees or keep the API blocked. No custom HKDF implementation.

## Further HMAC implementation review (exact published 0.13.0 source)

The published `hmac 0.13.0` source was inspected in addition to its feature metadata:

- `SimpleHmac<D>` derives `Clone` and stores both a digest state and an `opad_key` block. Its implementation has no explicit `Drop` or `ZeroizeOnDrop` implementation. The `zeroize` feature forwards to `digest/zeroize`; it does not, by itself, demonstrate erasure of the HMAC-owned `opad_key` field.
- The block-level `HmacCore<D>` stores two digest core states and is explicitly `Clone`; the published source likewise contains no explicit `Drop`/`ZeroizeOnDrop` implementation for the HMAC core. The optional digest zeroization feature may clear the underlying SHA-256 core state on drop, but this does not establish clearing of all HMAC wrapper/buffer state or cloned instances.
- `hkdf 0.13.0` exposes `SimpleHkdf` as an alternative alias, but it is only an alternate HMAC implementation, not a zeroization solution. Its HKDF expansion still clones HMAC state and holds intermediate digest outputs in `prev`; the source does not explicitly zeroize those outputs.
- Therefore neither `Hkdf<Sha256>` nor `SimpleHkdf<Sha256>` currently meets a strict claim that all PRK/HMAC/HKDF intermediates are erased. A zeroizing wrapper around only the final derived output cannot close this gap.

**Updated decision:** do not implement the proposed HKDF API on the assumption that enabling `hmac/zeroize` or switching to `SimpleHkdf` solves intermediate-secret lifecycle. Keep this increment blocked while evaluating an established alternative whose exact released source demonstrates the required cleanup semantics. If no suitable implementation is found, explicitly narrow the AEGIS-PQ guarantee and obtain a security review before exposing the API; do not write a custom HKDF.

## Alternative candidate review: AWS-LC via `aws-lc-rs`

`aws-lc-rs` is a credible alternative to evaluate, not yet an approved dependency:

- Published `aws-lc-rs 1.18.1` declares Rust 1.71.0, so its own declared MSRV is compatible with this workspace's Rust 1.87 baseline.
- Its HKDF API is RFC 5869 based and offers HKDF-SHA-256. The crate uses AWS-LC through FFI rather than RustCrypto's generic HMAC implementation.
- In the inspected published `aws-lc-rs 1.6.2` HKDF source, `Salt` zeroizes its stored salt buffer on drop; extracted input key material is owned through `ZeroizeBoxSlice`, which zeroizes its boxed bytes on drop; the `Okm` object zeroizes its stored info buffer on drop. The ordinary `Salt::extract` path stores the input secret and salt and invokes AWS-LC HKDF during expansion rather than storing a Rust-side PRK byte array.
- Important caveats: the inspected source is version 1.6.2, not the latest 1.18.1 release; `Prk` is `Clone`; the less-safe PRK construction stores a Rust-side PRK array without an explicit zeroizing drop in that source; and the C backend's internal temporary cleanup still needs exact-version source review. We must use only the `Salt::extract` path if this candidate proceeds.
- The crate requires a C/C++ compiler; build and target support, supply-chain footprint, and project CI/MSRV impact must be measured before adoption. AWS-LC / aws-lc-rs must not be described as FIPS validated merely because a FIPS feature or module exists; validation is module/version/platform specific.

**Current assessment:** `aws-lc-rs 1.18.1` is the strongest candidate found so far because the crate's declared MSRV fits and its API has explicit zeroization for Rust-owned input/info buffers. It is not yet cleared for implementation. Inspect the exact 1.18.1 HKDF source and matching AWS-LC C implementation, verify cleanup semantics and supported targets, then run a minimal feature-gated MSRV/build experiment. Do not rely on the older 1.6.2 source as proof of 1.18.1 behavior.

## Exact pinned AWS-LC source review (aws-lc-rs v1.18.1)

The prior candidate assessment is now backed by the exact AWS-LC source revision bundled by the `aws-lc-sys 0.45.0` dependency declared by `aws-lc-rs 1.18.1`:

- `aws-lc-rs v1.18.1` declares Rust 1.71.0; `aws-lc-sys v0.45.0` also declares Rust 1.71.0.
- The `aws-lc-sys 0.45.0` manifest pins its AWS-LC source submodule to commit `02561621ffa4cf17c0c4f70bc11a82df36b42ae9`.
- At that exact AWS-LC commit, `crypto/fipsmodule/hkdf/hkdf.c` cleanses the stack PRK buffer on the one-shot `HKDF` path, including the shared error exit; `HKDF_expand` cleanses its `previous` block, cleans up the HMAC context, and zeroizes the output buffer on failure.
- At the same commit, `crypto/fipsmodule/hmac/hmac.c` implements `HMAC_CTX_cleanup` with `OPENSSL_cleanse` over the complete flat context; it also cleanses HMAC key/pad working arrays and the intermediate inner digest buffer.
- The published Rust wrapper's normal `Salt::extract` mode owns a copy of input keying material in `ZeroizeBoxSlice`, whose `Drop` calls `zeroize`. `Prk` clones share that owner through `Arc`, so the stored input is zeroized when the last shared owner is dropped. This mode calls the one-shot AWS-LC `HKDF` path during `Okm::fill`; it does not store a raw PRK in the Rust wrapper.
- `Prk` is `Clone`, but in the normal extract mode the clone shares the zeroizing IKM owner; avoid cloning it in AEGIS-PQ regardless. Do not use `Prk::new_less_safe`, which stores caller-supplied PRK bytes in an internal array and is outside the proposed API path.
- Salt and `info` are public context inputs. The Rust wrapper stores the salt in an `Arc<[u8]>` and borrows/concatenates `info`; these do not require secret zeroization under the intended API contract. The derived output is written into the caller's buffer, so AEGIS-PQ must own that buffer in a `Zeroizing` wrapper and expose only a scoped borrow.

**Updated assessment:** this exact-source review resolves the previously identified HKDF/HMAC intermediate concerns for the normal one-shot `Salt::extract` + `Prk::expand` path at the pinned AWS-LC revision. This is evidence of explicit cleanup in the reviewed Rust and C paths, not a guarantee against compiler-created copies, registers, crash dumps, memory remanence, or all platform/runtime behavior. It is also not a security audit or FIPS validation. `aws-lc-rs 1.18.1` is now approved for a minimal opt-in compatibility/behavior experiment, not yet for production integration.

## Required implementation constraints for the AWS-LC experiment

- Pin `aws-lc-rs = 1.18.1` exactly and record the resolved `aws-lc-sys 0.45.0` / AWS-LC commit in the lockfile and review notes.
- Use only `Salt::new(HKDF_SHA256, salt).extract(shared_secret)` followed by `Prk::expand(info, output_length).fill(output)`; never use `Prk::new_less_safe` or a separate exported PRK.
- Do not clone the `Prk`; keep it local to one derivation.
- Fill an output buffer owned by `zeroize::Zeroizing`, and expose its bytes only through the existing closure-scoped API pattern.
- Enforce the RFC 5869 SHA-256 output bound of 8160 bytes and a non-empty, unambiguously encoded `info` context at the AEGIS-PQ API boundary.
- Run RFC 5869 vectors, ML-KEM-to-HKDF integration tests, feature-isolation checks, and the full Rust 1.87 CI matrix before considering merge.

## Review gates

Before merging, confirm the exact dependency versions/MSRV through CI, review the API boundary, and retain the documented limitations. Do not imply complete zeroization beyond the reviewed AWS-LC source paths or claim production readiness.

## Reference

- RFC 5869: https://www.rfc-editor.org/rfc/rfc5869
