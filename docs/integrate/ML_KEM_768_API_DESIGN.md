# AEGIS-PQ Integrate: ML-KEM-768 API design

Status: feature-gated API under review  
Feature gate: `ml-kem-api` (opt-in; default features remain empty)  
Backend: RustCrypto `ml-kem = 0.3.4`, pinned in the core crate

## Goal

Provide a deliberately scoped ML-KEM-768 library boundary without implying production readiness. Keep Discover and the Marketplace Action independent of cryptographic execution.

## Current implementation

- Key generation, encapsulation, and decapsulation are exposed through a thin API.
- The private decapsulation key is held in an AEGIS-PQ newtype with a private field. The wrapper intentionally provides no `Debug`, `Clone`, or public byte-conversion implementation.
- The public key and ciphertext remain backend types.
- The shared secret is held in `zeroize::Zeroizing<SharedKey>` behind a non-`Copy`, non-`Clone` AEGIS-PQ wrapper. Its `with_bytes` closure lends a byte slice for scoped use; callers can still deliberately copy it, so this is a guardrail rather than a guarantee against every copy.
- The wrapper narrows accidental API exposure; it does **not** prove complete zeroization, prevent memory disclosure, or secure application storage and lifecycle.

## Security boundaries and non-goals

- No general-purpose encryption/decryption API or protocol, TLS, certificate, PKI, HSM, or KMS integration.
- No custom cryptographic primitives.
- No FIPS 140 validation, ACVP validation, certification, side-channel-resistance, or independent-audit claim.
- No stable serialization or long-term key-storage format.
- No automatic enablement of ML-KEM in default builds.
- ML-KEM establishes shared key material; it does not encrypt application data. Protocols require a reviewed KDF with context binding and authenticated encryption.

## Secret handling review requirements

1. The pinned crate's 0.3.4 source has a feature-gated `Drop` implementation for `DecapsulationKey` that zeroizes the PKE decryption key, seed material when present, and implicit-rejection value. The backend type also derives `Clone`; the AEGIS-PQ private-key wrapper intentionally does not expose that trait. Copies made inside the backend or before wrapping remain outside this wrapper guarantee.
2. `SharedKey` is a 32-byte `hybrid_array::Array` that implements both `Zeroize` and `Copy`. AEGIS-PQ wraps it in `zeroize::Zeroizing` and exposes only scoped borrowing through `with_bytes`. This reduces accidental copies but cannot prevent a caller from deliberately copying borrowed bytes.
3. Any future KDF integration must be reviewed for its own input handling and intermediate copies. Prefer an API that consumes the shared-secret wrapper and minimizes copies.
4. Document application responsibilities for key storage, rotation, process memory, crash dumps, and logging.
5. Do not claim that wrappers or zeroization eliminate all memory-remanence risks or make the API production-safe.

## HKDF-SHA-256 integration increment

The opt-in ml-kem-kdf feature adds HKDF-SHA-256 through the RustCrypto hkdf 0.12.4 and sha2 0.10.8 crates. It derives exactly 32 bytes of generic key material from the shared-secret wrapper.

- The caller supplies the protocol salt and a non-empty protocol context.
- A fixed AEGIS-PQ / ML-KEM-768 / HKDF-SHA-256 versioned domain separator is prepended to the context.
- Caller context is bounded to 1,024 bytes.
- The derived key is held in a zeroizing, non-Copy, non-Clone wrapper and exposed only through scoped borrowing.
- CI tests the opt-in feature on stable and Rust 1.87, including Clippy on stable.
- Tests cover deterministic derivation for identical inputs, salt/context separation, invalid context bounds, and RFC 5869 SHA-256 test case 1.

This is a KDF primitive integration, not a complete protocol design. The salt and context semantics must be specified by each consuming protocol. The API does not provide AEAD, nonce management, message authentication, replay protection, or key rotation. The scoped-borrowing API is a guardrail, not a guarantee that callers cannot copy key bytes.

## Serialization and errors

Serialization remains deferred until encoding sizes, canonical encoding, validation, zeroization, and interoperability requirements are reviewed. Decapsulation follows FIPS 203 implicit rejection; a returned shared secret is not an authenticity signal. Do not invent malformed-ciphertext errors for the implicit-rejection operation. Any future parsing and policy errors must be separately designed and must not leak secret material.

## Existing evidence to preserve

The repository includes a local ML-KEM-768 round trip, pinned NIST ACVP sample-vector tests, and a separate OpenSSL harness for covered deterministic encapsulation/decapsulation outputs. These are scoped engineering tests, not ACVP validation, FIPS 140 validation, side-channel assessment, or a security audit.

## Acceptance criteria

- Feature-gated API and explicit backend-type exposure documented.
- Private-key and shared-secret wrappers have no public formatting, cloning, or byte-conversion surface; shared-secret access is closure-scoped.
- No project-added logging or formatting of secret material.
- Round-trip, HKDF known-answer and context-separation tests, NIST sample-vector, OpenSSL interoperability, default-feature isolation, formatting, Clippy, and workspace tests pass.
- Independent cryptographic review before any production-readiness claim.

## References

- RFC 5869: https://www.rfc-editor.org/rfc/rfc5869\n- FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- RustCrypto ML-KEM: https://github.com/RustCrypto/KEMs/tree/master/ml-kem
- Existing evaluation implementation: `crates/aegis-pq-core/src/ml_kem_eval.rs`
