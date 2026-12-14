#![cfg(feature = "ml-kem-aead")]

use aegis_pq_core::{
    ml_kem::{encapsulate, generate_keypair},
    ml_kem_aead::{open, seal},
    ml_kem_kdf::derive_key,
};

#[test]
fn secret_and_plaintext_bytes_are_available_through_scoped_borrows() {
    let (_private_key, public_key) = generate_keypair();
    let (_kem_ciphertext, shared_secret) = encapsulate(&public_key);
    let derived_key = derive_key(&shared_secret, b"lifecycle-test-salt", b"lifecycle-test/v1")
        .expect("valid KDF inputs");

    // The closure observes bytes without exposing a public byte-extraction API.
    assert!(shared_secret.with_bytes(|bytes| !bytes.is_empty()));
    assert!(derived_key.with_bytes(|bytes| bytes.len() == 32));

    let sealed = seal(
        &derived_key,
        b"lifecycle-test/metadata",
        b"short-lived plaintext",
    )
    .expect("seal");
    let plaintext = open(&derived_key, b"lifecycle-test/metadata", &sealed).expect("open");
    assert!(plaintext.with_bytes(|bytes| bytes == b"short-lived plaintext"));
}

// These tests verify the scoped-borrow API contract only. The underlying
// wrappers contain zeroizing allocations, but the outer wrapper types do not
// automatically implement zeroize::ZeroizeOnDrop. This test does not inspect
// memory after drop or prove erasure of compiler temporaries, registers,
// backend copies, or caller-created copies.
//
// The pinned ml-kem 0.3.4 backend's feature-gated DecapsulationKey Drop
// implementation was inspected and is documented in
// docs/integrate/ML_KEM_PRIVATE_KEY_LIFECYCLE.md. This test still makes no
// assertion about memory after drop or complete erasure.
