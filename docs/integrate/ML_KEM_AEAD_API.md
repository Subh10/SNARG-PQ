# ML-KEM-768 → HKDF-SHA-256 → AES-256-GCM-SIV (developer preview)

This document describes the opt-in primitive API currently proposed in PR #6. It is not a protocol specification and is not a recommendation to deploy the current branch in production.

## Feature gate

The API is available only when the `aegis-pq-core/ml-kem-aead` Cargo feature is enabled. This feature also enables the ML-KEM API and HKDF integration. The crate's default feature set remains unchanged.

## Operation model

1. ML-KEM-768 encapsulation and decapsulation establish the same shared secret at the two endpoints.
2. HKDF-SHA-256 derives a 32-byte key from that shared secret, the protocol salt, and a non-empty protocol context.
3. AES-256-GCM-SIV seals application plaintext using that derived key.
4. The sender transmits the ML-KEM ciphertext (for the receiver's decapsulation) and the AEAD nonce/ciphertext (for the receiver's authenticated decryption), plus any protocol framing required by the application.

The KEM ciphertext and AEAD ciphertext are distinct values with distinct purposes. ML-KEM is not application-data encryption.

## API sketch

The following is a conceptual usage sequence; callers must supply protocol-defined context, salt, and authenticated metadata:

```rust
use aegis_pq_core::{
    ml_kem::{encapsulate, decapsulate, generate_keypair},
    ml_kem_kdf::derive_key,
    ml_kem_aead::{open, seal},
};

let (recipient_private_key, recipient_public_key) = generate_keypair();

// Sender:
let (kem_ciphertext, sender_shared_secret) = encapsulate(&recipient_public_key);
let sender_key = derive_key(
    &sender_shared_secret,
    protocol_salt,
    b"your-protocol/your-purpose/v1",
)?;
let sealed = seal(&sender_key, authenticated_metadata, plaintext)?;

// Receiver, after receiving kem_ciphertext and sealed:
let receiver_shared_secret = decapsulate(&recipient_private_key, &kem_ciphertext);
let receiver_key = derive_key(
    &receiver_shared_secret,
    protocol_salt,
    b"your-protocol/your-purpose/v1",
)?;
let opened = open(&receiver_key, authenticated_metadata, &sealed)?;
opened.with_bytes(|authenticated_plaintext| {
    // Consume the authenticated plaintext here.
});
```

The example omits application error handling and transport encoding. The current API does not define serialization for the KEM or AEAD values.

## Security boundaries and limitations

- **No peer authentication:** possession of a recipient public key does not by itself authenticate the sender or bind the key to an identity. Applications need an authenticated key-distribution and identity-binding protocol.
- **No replay protection:** valid ciphertexts can be replayed. Applications must define message identifiers, sequence numbers, freshness windows, and replay state.
- **No protocol framing:** the application must define versioning, algorithm identifiers, KEM ciphertext transport, nonce/ciphertext encoding, message limits, and downgrade handling.
- **Nonce handling:** the API generates a random 96-bit nonce for each seal call and returns it with the ciphertext. AES-GCM-SIV is nonce-misuse-resistant, not misuse-proof; fresh nonces remain the intended operating practice.
- **Associated data:** caller-supplied AAD is authenticated but not encrypted. Both parties must supply identical AAD bytes.
- **Plaintext lifetime:** successful decryption returns a wrapper backed by a zeroizing allocation and exposes a scoped borrow. This cannot prevent callers from copying, logging, or retaining plaintext elsewhere.
- **Secret cleanup:** the derived-key wrapper and selected backend components use zeroization support. This is not a proof that every compiler temporary, register, stack copy, backend copy, or caller-created copy is erased.
- **No certification or audit claim:** passing repository CI, RFC test vectors, and interoperability checks does not establish FIPS validation, a security audit, side-channel resistance, or production readiness.

## Validation scope

The repository's feature-gated tests cover the ML-KEM → HKDF → AEAD round trip, authenticated-data mismatch, ciphertext and tag tampering, nonce tampering, empty and truncated ciphertext rejection, wrong-key rejection, fresh-nonce behavior across separate seal calls, binary payload preservation, empty plaintext, and transport-parts reconstruction. The backend probe separately covers an RFC 8452 AES-256-GCM-SIV known-answer vector. These are regression tests for selected behavior, not a complete cryptographic validation suite.

Keep this feature opt-in and obtain independent cryptographic and protocol review before production use.
