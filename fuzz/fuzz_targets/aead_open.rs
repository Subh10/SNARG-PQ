#![no_main]

use snarg_pq_core::{
    ml_kem::{encapsulate, generate_keypair},
    ml_kem_aead::{MlKemAeadCiphertext, open},
    ml_kem_kdf::derive_key,
};
use snarg_pq_core_fuzz::partition_aead_input;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((nonce, aad, ciphertext_bytes)) = partition_aead_input(data) else {
        return;
    };

    // Generate a valid, independent key for each input. Fuzzed bytes control
    // only the public transport data and associated data passed to open().
    let (_private_key, public_key) = generate_keypair();
    let (_kem_ciphertext, shared_secret) = encapsulate(&public_key);
    let key = derive_key(&shared_secret, b"fuzz-salt", b"snarg-pq/fuzz/aead-open/v1")
        .expect("fixed bounded HKDF inputs");
    let ciphertext = MlKemAeadCiphertext::from_parts(nonce, ciphertext_bytes.to_vec());

    // Both authenticated success and ordinary rejection are valid outcomes.
    // The target asserts that arbitrary bounded input never panics.
    let _ = open(&key, aad, &ciphertext);
});
