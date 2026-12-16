//! Opt-in ML-KEM-768 integration self-test.
//!
//! This module is for evaluation only. It deliberately does not expose key
//! serialization, network protocols, or a general-purpose encryption API.

use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem},
};

/// Generate an ephemeral ML-KEM-768 keypair and verify that encapsulation and
/// decapsulation produce the same shared secret.
///
/// This confirms a local round trip only. It is not a conformance, security,
/// interoperability, or production-readiness test.
pub fn self_test() -> bool {
    let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
    let (ciphertext, sender_shared_secret) = encapsulation_key.encapsulate();
    let receiver_shared_secret = decapsulation_key.decapsulate(&ciphertext);

    sender_shared_secret == receiver_shared_secret
}

#[cfg(test)]
mod tests {
    #[test]
    fn ml_kem_768_round_trip_succeeds() {
        assert!(super::self_test());
    }
}
