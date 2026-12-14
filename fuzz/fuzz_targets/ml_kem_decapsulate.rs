#![no_main]

use snarg_pq_core::ml_kem::{decapsulate, generate_keypair, MlKem768Ciphertext};
use snarg_pq_core_fuzz::normalize_ml_kem_ciphertext;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The public typed API accepts exactly 1,088 bytes. Short inputs are
    // zero-padded; oversized inputs are rejected rather than truncated.
    let Some(encoded) = normalize_ml_kem_ciphertext(data) else {
        return;
    };
    let ciphertext: MlKem768Ciphertext = encoded
        .as_slice()
        .try_into()
        .expect("the buffer has the ML-KEM-768 ciphertext length");

    let (private_key, _public_key) = generate_keypair();

    // FIPS 203 implicit rejection means arbitrary fixed-length ciphertexts
    // yield a shared secret rather than an authentication-style error.
    // The assertion checks the public API's fixed 32-byte result only.
    let shared_secret = decapsulate(&private_key, &ciphertext);
    shared_secret.with_bytes(|bytes| assert_eq!(bytes.len(), 32));
});
