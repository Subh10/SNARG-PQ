# AEGIS-PQ Integrate: developer quickstart (preview)

This quickstart demonstrates the current opt-in ML-KEM-768 → HKDF-SHA-256 → AES-256-GCM-SIV primitive APIs. It is a developer example, not a protocol specification or production deployment guide.

## Run the example

From the repository root:

```sh
cargo run -p aegis-pq-core --example ml_kem_aead --features ml-kem-aead
```

The example source is [`crates/aegis-pq-core/examples/ml_kem_aead.rs`](../../crates/aegis-pq-core/examples/ml_kem_aead.rs). It composes the public APIs and checks that the receiver obtains the original payload after ML-KEM decapsulation, HKDF derivation, and AEAD authentication/decryption.

## API sequence

1. The recipient generates an ML-KEM-768 keypair.
2. The sender encapsulates to the recipient's public key, obtaining a KEM ciphertext and shared secret.
3. Both sides derive a 32-byte key with `derive_key(shared_secret, salt, context)`. The context must be non-empty and at most 1024 bytes; the salt is at most 1024 bytes.
4. The sender calls `seal(key, associated_data, plaintext)`. The result contains a randomly generated 96-bit nonce and AEAD ciphertext including its authentication tag.
5. The receiver calls `decapsulate(private_key, kem_ciphertext)`, derives the same key, reconstructs the AEAD ciphertext from its nonce and ciphertext bytes, then calls `open(key, associated_data, ciphertext)`.
6. The receiver consumes authenticated plaintext through `with_bytes`.

The KEM ciphertext and AEAD ciphertext are separate transport values. The nonce is public and must accompany the AEAD ciphertext. Associated data is authenticated but remains visible.

## Before using this in an application

The example intentionally generates the recipient keypair in one process and passes the values directly. It does not demonstrate network transport, identity verification, or deployment trust. An application still needs a reviewed design for:

- Authenticated distribution and rotation/revocation of recipient public keys.
- Sender/client authentication and authorization.
- Canonical, versioned, bounded message framing and transport encoding.
- Replay prevention, request freshness, idempotency, and persistent replay state.
- Key purpose separation, session lifetime, and rekey/termination rules.
- Operational handling of errors, logging, plaintext lifetime, and resource limits.

ML-KEM public-key possession is not proof of the key owner's identity. ML-KEM decapsulation uses implicit rejection; a returned shared secret is not proof that a KEM ciphertext was authentic. AES-256-GCM-SIV is nonce-misuse-resistant, not misuse-proof. The primitive API does not provide replay protection or peer authentication.

## Scope and assurance

This quickstart does not define a handshake, wire protocol, secure API messaging format, or complete end-to-end security architecture. TLS 1.3 remains the transport baseline in any eventual application profile. This opt-in integration has not been independently audited and is not FIPS validated or certified. Passing CI and example compilation do not establish production readiness or side-channel resistance.

See [the detailed primitive API notes](ML_KEM_AEAD_API.md) for the API's current boundaries and validation scope.
