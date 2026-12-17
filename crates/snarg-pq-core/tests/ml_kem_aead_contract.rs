#![cfg(feature = "ml-kem-aead")]

use aegis_pq_core::{
    ml_kem::{encapsulate, generate_keypair},
    ml_kem_aead::{MlKemAeadCiphertext, MlKemAeadError, open, seal},
    ml_kem_kdf::{MAX_CONTEXT_LENGTH, MAX_SALT_LENGTH, MlKemKdfError, derive_key},
};

fn derived_test_key() -> aegis_pq_core::ml_kem_kdf::MlKem768DerivedKey {
    let (_private_key, public_key) = generate_keypair();
    let (_kem_ciphertext, shared_secret) = encapsulate(&public_key);
    derive_key(&shared_secret, b"contract-test-salt", b"contract-test/v1")
        .expect("valid test KDF inputs")
}

#[test]
fn public_transport_parts_round_trip() {
    let key = derived_test_key();
    let metadata = b"POST /v1/messages";
    let payload = b"public API contract test";

    let sealed = seal(&key, metadata, payload).expect("seal");
    let (nonce, ciphertext) = sealed.into_parts();
    let received = MlKemAeadCiphertext::from_parts(nonce, ciphertext);
    let opened = open(&key, metadata, &received).expect("open reconstructed transport parts");

    assert!(opened.with_bytes(|bytes| bytes == payload));
}

#[test]
fn public_api_rejects_modified_metadata() {
    let key = derived_test_key();
    let sealed = seal(&key, b"POST /v1/messages", b"payload").expect("seal");

    assert!(matches!(
        open(&key, b"POST /v1/other", &sealed),
        Err(MlKemAeadError::AuthenticationFailed)
    ));
}

#[test]
fn public_api_rejects_malformed_transport_ciphertexts() {
    let key = derived_test_key();

    for bytes in [Vec::new(), vec![0_u8; 1], vec![0_u8; 15]] {
        let received = MlKemAeadCiphertext::from_parts([0_u8; 12], bytes);
        assert!(matches!(
            open(&key, b"metadata", &received),
            Err(MlKemAeadError::AuthenticationFailed)
        ));
    }
}

#[test]
fn public_kdf_accepts_documented_maximum_salt_and_context() {
    let (_private_key, public_key) = generate_keypair();
    let (_kem_ciphertext, shared_secret) = encapsulate(&public_key);
    let salt = vec![0x53; MAX_SALT_LENGTH];
    let context = vec![0x43; MAX_CONTEXT_LENGTH];

    assert!(derive_key(&shared_secret, &salt, &context).is_ok());
}

#[test]
fn public_kdf_rejects_inputs_one_byte_over_documented_limits() {
    let (_private_key, public_key) = generate_keypair();
    let (_kem_ciphertext, shared_secret) = encapsulate(&public_key);
    let oversized_salt = vec![0x53; MAX_SALT_LENGTH + 1];
    let oversized_context = vec![0x43; MAX_CONTEXT_LENGTH + 1];

    assert!(matches!(
        derive_key(&shared_secret, &oversized_salt, b"contract-test/v1"),
        Err(MlKemKdfError::SaltTooLong)
    ));
    assert!(matches!(
        derive_key(&shared_secret, b"contract-test-salt", &oversized_context),
        Err(MlKemKdfError::ContextTooLong)
    ));
}
