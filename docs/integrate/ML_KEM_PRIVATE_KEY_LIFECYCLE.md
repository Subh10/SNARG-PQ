# ML-KEM private-key lifecycle notes

## Scope

This note records a source-level inspection of the exact RustCrypto `ml-kem` **0.3.4** source revision used by this repository. It is not an independent cryptographic audit, memory-forensics result, or proof that all copies of secret material are erased.

Pinned upstream sources:

- [`decapsulation_key.rs`, tag `ml-kem/v0.3.4`](https://github.com/RustCrypto/KEMs/blob/ml-kem/v0.3.4/ml-kem/src/decapsulation_key.rs)
- [`Cargo.toml`, tag `ml-kem/v0.3.4`](https://github.com/RustCrypto/KEMs/blob/ml-kem/v0.3.4/ml-kem/Cargo.toml)

## What the inspected source establishes

The AEGIS-PQ dependency is pinned to `ml-kem = 0.3.4` with the `zeroize` feature enabled. In that upstream version:

- The `zeroize` feature enables `module-lattice/zeroize` and the optional `zeroize` dependency.
- `DecapsulationKey<P>` has a feature-gated `Drop` implementation.
- That implementation calls `zeroize()` on the private PKE decryption key (`dk_pke`), the optional seed (`d`), and the implicit-rejection secret (`z`).
- The same feature-gated type implements `ZeroizeOnDrop`.
- The encapsulation key (`ek`) is public key material.

Because AEGIS-PQ's `MlKem768PrivateKey` owns the backend `DecapsulationKey768` and does not suppress its destructor, dropping the wrapper drops the backend value and invokes that feature-gated cleanup.

## Important limits

This is a source-level finding about the pinned backend type and feature configuration only. It does **not** establish:

- erasure of compiler temporaries, CPU registers, swap, crash dumps, or copies made outside the wrapper;
- that every internal operation or dependency temporary is zeroized;
- that backend values cannot be cloned internally (the upstream backend type derives `Clone`; AEGIS-PQ's public wrapper intentionally does not);
- resistance to memory disclosure, side channels, or process compromise;
- a formal verification result, independent audit, FIPS validation, or production-readiness determination.

The public AEGIS-PQ wrapper does not expose a clone or raw private-key byte-export API. Keep that API boundary; do not add a custom `Drop` implementation or claim complete zeroization based on this inspection.

## Maintenance requirement

Re-check this source-level conclusion whenever the pinned `ml-kem` version, enabled features, or key wrapper changes. The cleanup conclusion is valid only for the inspected 0.3.4 source and the enabled `zeroize` feature.
