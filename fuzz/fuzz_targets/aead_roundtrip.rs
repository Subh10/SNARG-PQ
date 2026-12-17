#![no_main]

use snarg_pq_core::{
    ml_kem::{encapsulate, generate_keypair},
    ml_kem_aead::{open, seal},
    ml_kem_kdf::derive_key,
};
use snarg_pq_core_fuzz::partition_aead_input;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Reuse the bounded layout: the nonce field is ignored here because seal
    // generates its own fresh nonce. AAD and the trailing payload become the
    // authenticated metadata and plaintext for a valid open() path.
    let Some((_unused_nonce, aad, plaintext)) = partition_aead_input(data) else {
        return;
    };

    let (_private_key, public_key) = generate_keypair();
    let (_kem_ciphertext, shared_secret) = encapsulate(&public_key);
    let key = derive_key(&shared_secret, b"fuzz-salt", b"snarg-pq/fuzz/aead-roundtrip/v1")
        .expect("fixed bounded HKDF inputs");

    let ciphertext = seal(&key, aad, plaintext).expect("bounded AEAD seal should succeed");
    let opened = open(&key, aad, &ciphertext).expect("freshly sealed ciphertext should open");
    opened.with_bytes(|recovered| assert_eq!(recovered, plaintext));
});
