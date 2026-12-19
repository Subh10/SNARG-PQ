# Integrate key-schedule and plaintext lifecycle notes

## Scope

This is a source-level review of the exact direct dependency versions pinned in `crates/aegis-pq-core/Cargo.toml` on this branch:

- `aws-lc-rs = 1.18.1`
- `aes-gcm-siv = 0.12.1`
- `aes = 0.9.1`
- `polyval = 0.7.1`

It records behavior visible in those upstream source versions and the AEGIS-PQ call paths. It is not a memory-forensics result, formal verification, independent cryptographic audit, or proof that every copy of secret material is erased.

## HKDF-SHA-256 (AWS-LC)

Pinned upstream source: [aws-lc-rs 1.18.1 hkdf.rs](https://github.com/aws/aws-lc-rs/blob/v1.18.1/aws-lc-rs/src/hkdf.rs).

The inspected implementation shows:

- `Salt::extract` copies the input secret into a `ZeroizeBoxSlice` held through an `Arc`.
- `ZeroizeBoxSlice::drop` calls `zeroize()` on its boxed slice.
- `Prk::drop` zeroizes the inline PRK byte array when the `Expand` representation is used.
- `PrkMode` and `Prk` are cloneable upstream types; cloning an extract/expand PRK can extend the lifetime of the shared secret allocation. AEGIS-PQ does not clone the PRK in its current derivation path.
- AEGIS-PQ writes the 32-byte output into `Zeroizing<[u8; 32]>`.

The current code does not construct a PRK from caller-supplied bytes or clone it. The KDF `info` buffer contains only the fixed domain separator and caller-supplied context, which are protocol metadata rather than secret key material.

This source inspection does not establish cleanup of every internal AWS-LC C implementation temporary, CPU register, compiler-created copy, or memory outside the Rust values described above.

## AES-256-GCM-SIV and AES key schedule

Pinned upstream sources:

- [aes-gcm-siv 0.12.1 implementation](https://github.com/RustCrypto/AEADs/blob/aes-gcm-siv-v0.12.1/aes-gcm-siv/src/lib.rs)
- [aes 0.9.1 software backend](https://github.com/RustCrypto/block-ciphers/blob/aes-v0.9.1/aes/src/soft.rs)
- [aes 0.9.1 autodetect backend](https://github.com/RustCrypto/block-ciphers/blob/aes-v0.9.1/aes/src/autodetect.rs)

The inspected AES-GCM-SIV implementation:

- With its `zeroize` feature enabled, explicitly zeroizes the temporary POLYVAL key, derived encryption key, and derivation block in its per-nonce cipher initialization.
- Stores the per-operation AES encryption state and POLYVAL state in a temporary cipher object.
- The pinned AES backends have feature-gated `Drop` implementations that zeroize AES key-schedule state; the corresponding `ZeroizeOnDrop` marker is also feature-gated.
- AEGIS-PQ enables `aes/zeroize` directly and enables `aes-gcm-siv/zeroize`.

## POLYVAL state

Pinned upstream source: [polyval 0.7.1 implementation](https://github.com/RustCrypto/universal-hashes/blob/polyval-v0.7.1/polyval/src/lib.rs).

The inspected `Polyval` type has a `Drop` implementation which calls `self.state.zeroize()` when the `zeroize` feature is enabled. AEGIS-PQ enables `polyval/zeroize` directly.

## AEGIS-PQ call-path boundaries

- The derived 32-byte key is stored in `Zeroizing<[u8; 32]>` and borrowed through `with_bytes`.
- `seal` and `open` instantiate the AEAD cipher inside the scoped key-borrow closure, so the cipher value is dropped when that operation returns.
- Successfully authenticated plaintext is wrapped in `Zeroizing<Vec<u8>>` before being exposed through the scoped-borrow API.
- The ciphertext and nonce are public transport material and are not zeroized by these wrappers.
- Associated data and the KDF context are caller-provided metadata; they are not treated as secret by this API.

## Limits and maintenance

These findings support a narrow statement: the inspected pinned Rust dependency implementations provide explicit zeroization for the listed Rust-managed key and state buffers when the configured features are enabled.

They do **not** prove erasure of compiler temporaries, CPU registers, stack remnants, allocator copies, caller-created copies, crash dumps, swap, or every internal native-library temporary. They do not establish side-channel resistance, process-compromise protection, complete zeroization, or production readiness.

Re-inspect these exact source versions and feature flags whenever any direct or transitive cryptographic dependency, enabled feature, or key-handling call path changes. Confirm the resolved dependency graph in CI (including transitive versions) as part of release review.

## Error-path observations

The current call paths were also checked for ordinary error returns:

- KDF input bounds and the non-empty-context requirement are checked before the shared-secret borrow begins. If HKDF expansion or output filling returns an error, the local `Zeroizing<[u8; 32]>` output is dropped through its zeroizing wrapper.
- The AES key length passed to `Aes256GcmSiv::new_from_slice` is always the fixed 32-byte derived-key array. The `expect` therefore relies on an invariant enforced by the type and does not depend on caller-controlled key length.
- Encryption and decryption map backend errors to fixed public error variants rather than returning backend details.
- In the pinned AES-GCM-SIV 0.12.1 implementation, failed tag verification re-encrypts the in-place plaintext buffer before returning an authentication error. The public `open` API returns no plaintext on that error path.
- The AEAD cipher object is local to the scoped key-borrow closure and is dropped on either success or ordinary error return. AES and POLYVAL state cleanup remains dependent on the pinned crates and enabled feature flags described above.

These observations cover source-visible ordinary error handling only. They do not establish behavior under process termination, panic/abort, power loss, memory corruption, or every allocation failure path. The public API does not promise that callers' own plaintext input buffers or copies are erased.
