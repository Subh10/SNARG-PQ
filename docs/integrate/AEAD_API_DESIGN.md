# SNARG-PQ Integrate: AEAD API design

Status: design-only; RustCrypto AES-GCM-SIV candidate under review; no AEAD implementation is included in this branch
Parent: HKDF integration PR #3, head `cc140f494da33aa3a1dfc4bd9212300225a0ac81`
Candidate backend: RustCrypto `aes-gcm-siv = 0.12.1` with exact `aes = 0.9.1` and `polyval = 0.7.1` pins
Candidate construction: AES-256-GCM-SIV (RFC 8452), 256-bit key, 96-bit nonce, 128-bit tag

## Goal

Add a small, opt-in authenticated-encryption boundary that consumes the 32-byte key derived by SNARG-PQ's ML-KEM-768 + HKDF-SHA-256 path. Use an established library implementation; do not implement AES, POLYVAL, GCM-SIV, nonce generation, or tag verification ourselves.

This is an AEAD primitive wrapper, not a complete secure messaging protocol. ML-KEM does not authenticate the peer or the encapsulation sender. AEAD authenticates ciphertext under a key and supplied AAD; it does not independently establish identity, prevent replay, or define a key exchange protocol.

## Candidate and rationale

The published `aws-lc-rs 1.18.1` AEAD API includes `AES_256_GCM_SIV` and `RandomizedNonceKey`. The algorithm documentation specifies 128-bit tags and 96-bit nonces, and describes GCM-SIV as nonce-reuse resistant. The randomized-nonce wrapper supports AES-256-GCM-SIV and creates a 96-bit nonce using the crate's random source before sealing. It returns the nonce to the caller, and the opening operation accepts that nonce.

For this initial integration, AES-256-GCM-SIV is preferred over ordinary AES-256-GCM because the wrapper can generate a fresh nonce and the construction is designed to reduce the damage from accidental nonce reuse. This does not make nonce management irrelevant: use fresh random nonces, bind the nonce into the serialized envelope, and document the construction's usage limits. Do not intentionally reuse nonces or treat GCM-SIV as a replay defense.

The choice is provisional until exact-version source review and RFC 8452 test coverage are complete. AES-GCM-SIV is not interchangeable with AES-GCM, and its support/interoperability profile differs. Do not claim FIPS approval or validation for this construction.

## Proposed feature boundary

- Add an opt-in `ml-kem-aead` feature depending on `ml-kem-kdf`; keep default features empty.
- Keep the AEAD backend feature-gated and pin `aes-gcm-siv = 0.12.1`, `aes = 0.9.1`, and `polyval = 0.7.1` exactly. The latter two direct optional dependencies are included to activate their own `zeroize` features through Cargo feature unification.
- Use only RustCrypto `Aes256GcmSiv` for the first API; do not expose algorithm selection in v1.
- Do not expose a generic caller-selected algorithm parameter in v1.
- Do not expose raw AES keys, raw key bytes, arbitrary nonce generation, or lower-level `LessSafeKey` APIs.
- Keep this module separate from ML-KEM, HKDF, inventory/discovery, and Marketplace action code.

## Proposed API shape (subject to source review)

Conceptual API:

```rust
pub struct AeadCiphertext {
    nonce: [u8; 12],
    ciphertext_and_tag: Vec<u8>,
}

pub struct AeadPlaintext(Zeroizing<Vec<u8>>);

pub fn seal(
    key: &MlKem768DerivedKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<AeadCiphertext, AeadError>;

pub fn open(
    key: &MlKem768DerivedKey,
    envelope: &AeadCiphertext,
    aad: &[u8],
) -> Result<AeadPlaintext, AeadError>;
```

- `AeadCiphertext` may expose read-only nonce/ciphertext accessors and a carefully specified serialization format. Ciphertext and nonce are public; do not derive `Debug` if doing so would encourage logging large or protocol-sensitive payloads.
- `AeadPlaintext` must not implement `Debug`, `Clone`, or `Copy`. Expose plaintext only through a closure-scoped borrow; its backing buffer is zeroizing on drop.
- The key remains the existing `MlKem768DerivedKey` wrapper. Borrow it through the existing scoped API and construct the RustCrypto `Aes256GcmSiv` key wrapper locally for each operation.
- Generate a fresh 96-bit nonce from the operating-system CSPRNG for each seal operation; serialize it with the ciphertext and reconstruct the fixed-size nonce on open.
- The authentication tag is appended to the ciphertext as required by the backend API; the first version uses the backend's full 128-bit tag.
- The fixed legacy AEAD protocol domain separator is prepended to caller AAD. Caller AAD must be an unambiguously encoded protocol context; it should bind relevant protocol version, algorithm suite, sender/recipient roles or identities, and message metadata. These are protocol design responsibilities, not inferred by the library.

This API shape is a proposal only. Confirm ownership, error semantics, nonce conversion, and zeroization behavior against the exact 1.18.1 source before writing code.

## Input bounds and failure behavior

Initial proposed API limits (must be confirmed against backend limits and documented):
- Plaintext: at most 16 MiB per record.
- Caller AAD: at most 64 KiB.
- Nonce: exactly 12 bytes.
- Authentication tag: exactly 16 bytes, appended by the backend.

On open:
- Do not return or expose plaintext until authentication succeeds.
- Decrypt into a temporary `Zeroizing<Vec<u8>>` buffer.
- If tag verification fails, return one generic authentication error; do not return partially decrypted bytes or distinguish tag/padding details.
- The backend documents that an in-place buffer may be overwritten in an unspecified way on authentication failure. The temporary zeroizing buffer must therefore be discarded on every failure path.
- Reject malformed envelopes (too-short ciphertext/tag, invalid nonce length, excessive size) before invoking the backend.
- Never log plaintext, key bytes, derived key material, or secret-bearing backend details.

## Nonce, key, and protocol lifecycle

- Fresh random nonce for each seal operation; serialize the returned nonce with the ciphertext.
- Do not intentionally reuse a nonce. GCM-SIV's nonce-misuse resistance is a damage-limiting property, not permission to reuse nonces.
- The caller/protocol remains responsible for replay detection, message ordering, sender authentication, peer identity, key confirmation, rekeying, key expiry, and session lifecycle.
- Do not use a single derived key across unrelated protocols or purposes. HKDF context separation must be specific to the protocol and key purpose.
- AAD is authenticated but not encrypted. Do not place secrets in AAD.
- ML-KEM encapsulation alone does not authenticate who created the ciphertext or who holds the shared secret. A secure protocol needs a separate authentication mechanism.
- Do not define wire compatibility, key storage, persistence, KMS/HSM integration, or TLS integration in this increment.

## Required tests before implementation is accepted

1. RFC 8452 AES-256-GCM-SIV known-answer vectors for empty and non-empty plaintext/AAD, including multi-block cases.
2. Seal/open round trip with a derived key, checking nonce length and tag length.
3. Negative tests for tampered ciphertext, tampered tag, tampered nonce, and altered AAD; all must fail authentication.
4. Verify that no plaintext is returned on authentication failure and that the temporary plaintext buffer is zeroizing.
5. Boundary tests for 0-byte plaintext, maximum plaintext, over-limit plaintext, empty AAD (if allowed), maximum AAD, and over-limit AAD.
6. Test distinct keys and contexts do not interoperate.
7. Verify default feature builds do not enable the AEAD feature or pull its optional dependency path.
8. Test on stable and Rust 1.87, plus existing NIST ML-KEM vector and OpenSSL interoperability workflows.
9. Review serialization parsing for length overflow, truncation, and allocation denial-of-service.

## Explicit non-goals

- No custom cryptographic primitive or mode implementation.
- No complete KEM + KDF + AEAD handshake or messaging protocol.
- No peer authentication, signatures, identity binding by assumption, replay defense, or key confirmation.
- No nonce persistence service, counter-based distributed nonce coordination, key rotation, KMS/HSM, or storage layer.
- No FIPS 140 validation, ACVP validation, certification, side-channel assessment, independent security audit, or production-readiness claim.

## Source review references

Exact-version public documentation/source inspected for the initial candidate:

- `aws-lc-rs 1.18.1` `aead::AES_256_GCM_SIV`: https://docs.rs/aws-lc-rs/1.18.1/aws_lc_rs/aead/constant.AES_256_GCM_SIV.html
- `aws-lc-rs 1.18.1` randomized nonce source: https://docs.rs/aws-lc-rs/1.18.1/src/aws_lc_rs/aead/rand_nonce.rs.html
- The randomized nonce source supports AES-256-GCM-SIV, creates a 12-byte nonce through `crate::rand::fill`, returns it from sealing, and accepts a `Nonce` for opening. It also documents that authentication failure may leave the in-place buffer overwritten in an unspecified way.

Generate a fresh random 96-bit nonce for every message. RFC 8452's misuse-resistance reduces the impact of accidental nonce reuse but does not remove usage bounds, replay protection, or the need to use a CSPRNG. Verify the 16 MiB/64 KiB API limits against backend and protocol constraints. Keep the AES-GCM-SIV construction distinct from AES-GCM and make no FIPS-validation claim.

## Review gate

RustCrypto AES-256-GCM-SIV is the current implementation candidate, subject to a minimal feature-gated build/test experiment that confirms the exact resolved versions and feature-unified zeroization behavior. Do not begin production API implementation until RFC 8452 vectors, key-lifecycle checks, backend size constraints, nonce generation, and envelope ownership/serialization are covered. Keep the AEAD feature opt-in and experimental through independent review.


## Rejected AWS-LC AEAD candidate (exact pinned source review)

The existing HKDF dependency pins AWS-LC source commit `02561621ffa4cf17c0c4f70bc11a82df36b42ae9`. Both AWS-LC AEAD alternatives were inspected and rejected for this API's intended key-lifecycle boundary:

- `crypto/cipher_extra/e_aesgcmsiv.c` defines both `aead_aes_gcm_siv_cleanup` and `aead_aes_gcm_siv_asm_cleanup` as empty functions. Their contexts hold expanded AES key schedules.
- `crypto/fipsmodule/cipher/e_aes.c` defines `aead_aes_gcm_cleanup` as an empty function. Its AES-GCM context holds an expanded AES key schedule and GCM key state. The AES-256-GCM internal-random-nonce method uses the same cleanup callback.
- `crypto/fipsmodule/cipher/aead.c` shows `EVP_AEAD_CTX_free` calling `EVP_AEAD_CTX_cleanup` and then `OPENSSL_free`; the cleanup routine calls the algorithm callback but does not call the available `EVP_AEAD_CTX_zero` routine.

Decision: do not use these AWS-LC AEAD paths while the API requires a demonstrable cleanup path for retained backend key state. The fact that the separate AWS-LC HKDF implementation explicitly cleans its PRK/HMAC intermediates does not imply that its AEAD key contexts have equivalent cleanup.

## RustCrypto AES-GCM-SIV exact-tag source review

Exact release tags inspected:

- `RustCrypto/AEADs`, tag `aes-gcm-siv-v0.12.1`: the crate declares Rust 1.85. Its `Cipher::new` derives per-record MAC/encryption keys and, with the crate's `zeroize` feature, explicitly zeroizes the temporary `mac_key`, `enc_key`, and AES block buffers after constructing the per-record cipher.
- `RustCrypto/block-ciphers`, tag `aes-v0.9.1`: the crate declares Rust 1.85. Its software, autodetected, x86, and ARM backends implement drop-time zeroization of the AES expanded-key state when the `zeroize` feature is enabled.
- `RustCrypto/universal-hashes`, tag `polyval-v0.7.1`: the crate declares Rust 1.85. `Polyval` implements `Drop` and clears its state when `zeroize` is enabled; both software and intrinsics state backends implement `Zeroize`.
- `aes-gcm-siv 0.12.1` has an implicit optional-dependency feature named `zeroize` that clears its own per-record intermediates. Its manifest does not forward that feature to `aes/zeroize` or `polyval/zeroize`; the SNARG-PQ feature must therefore enable those exact direct dependencies with their zeroize features as well.
- The outer `AesGcmSiv` type derives `Clone`; the SNARG-PQ wrapper must not expose `Clone` or otherwise permit key duplication. Its retained key-generating AES object is dropped as a member, and each per-record cipher owns AES and POLYVAL members whose drops clear their internal state under the enabled features.

This establishes explicit cleanup paths for the reviewed Rust-owned key schedules and POLYVAL state in the pinned dependency versions. It does not establish that every compiler register, stack copy, crash dump, or caller-created copy is erased. The SNARG-PQ API must not claim absolute zeroization or production security.

## Proposed exact dependency experiment

Feature-gated dependency experiment (not yet committed to Cargo.toml):

```toml
ml-kem-aead = ["ml-kem-kdf", "dep:aes-gcm-siv", "dep:aes", "dep:polyval"]

aes-gcm-siv = { version = "=0.12.1", default-features = false, features = ["aes", "alloc", "getrandom", "zeroize"], optional = true }
aes = { version = "=0.9.1", default-features = false, features = ["zeroize"], optional = true }
polyval = { version = "=0.7.1", default-features = false, features = ["zeroize"], optional = true }
```

The exact resolved graph must be checked with Cargo metadata/lockfile and tested on Rust 1.87 before proceeding. The direct `aes` and `polyval` entries intentionally unify the transitive feature flags and prevent a later semver-compatible release from silently changing the reviewed versions.
