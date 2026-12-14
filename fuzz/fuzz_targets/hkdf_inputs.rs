#![no_main]

use snarg_pq_core::{
    ml_kem::{encapsulate, generate_keypair},
    ml_kem_kdf::{MAX_CONTEXT_LENGTH, MAX_SALT_LENGTH, derive_key},
};
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_INPUT: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_FUZZ_INPUT {
        return;
    }

    let split = data.len() / 2;
    let salt = &data[..split];
    let context = &data[split..];

    // Exercise valid, empty, and over-limit input paths with a real
    // ML-KEM shared secret. Bounds are enforced by the public API.
    let (_private_key, public_key) = generate_keypair();
    let (_kem_ciphertext, shared_secret) = encapsulate(&public_key);

    let result = derive_key(&shared_secret, salt, context);
    if salt.len() <= MAX_SALT_LENGTH && !context.is_empty()
        && context.len() <= MAX_CONTEXT_LENGTH
    {
        assert!(result.is_ok());
    } else {
        assert!(result.is_err());
    }
});
