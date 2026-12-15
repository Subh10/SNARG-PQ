//! Feature-gated ML-KEM-768 primitives backed by RustCrypto.
//!
//! This API exposes key encapsulation only. It does not encrypt application data,
//! define a wire protocol, or establish that a caller's protocol is secure.
//! Treat returned shared secrets as key material and feed them into a reviewed
//! KDF before using them with an authenticated-encryption scheme.

use zeroize::Zeroizing;

use ml_kem::{
    Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, Kem, MlKem768, SharedKey,
};

/// ML-KEM-768 ciphertext produced during encapsulation.
pub type MlKem768Ciphertext = ml_kem::ml_kem_768::Ciphertext;

/// ML-KEM-768 private key held behind the SNARG-PQ API boundary.
///
/// This wrapper intentionally does not implement `Debug`, `Clone`, or public
/// byte-conversion traits. It does not by itself guarantee secure storage,
/// protection from memory disclosure, or complete zeroization of copies.
pub struct MlKem768PrivateKey(DecapsulationKey768);

/// ML-KEM-768 encapsulation (public) key.
pub type MlKem768PublicKey = EncapsulationKey768;

/// The 32-byte shared key established by ML-KEM-768.
///
/// This value is held in a zeroizing container and is not `Copy` or `Clone`.
/// Access is scoped to a closure; callers must not copy or log the bytes.
pub struct MlKem768SharedSecret(Zeroizing<SharedKey>);

impl MlKem768SharedSecret {
    /// Borrow the shared-secret bytes for a narrowly scoped operation such as
    /// a reviewed KDF. The closure must not retain or copy the secret bytes.
    pub fn with_bytes<R>(&self, operation: impl FnOnce(&[u8]) -> R) -> R {
        let bytes: &[u8] = self.0.as_ref();
        operation(bytes)
    }
}

/// Generate a fresh ML-KEM-768 private/public keypair using the backend's
/// configured cryptographically secure randomness source.
///
/// Returns (private/decapsulation key, public/encapsulation key).
pub fn generate_keypair() -> (MlKem768PrivateKey, MlKem768PublicKey) {
    let (private_key, public_key) = MlKem768::generate_keypair();
    (MlKem768PrivateKey(private_key), public_key)
}

/// Encapsulate a fresh shared secret to a recipient's public key.
///
/// Returns (ciphertext, shared secret). The ciphertext can be sent to the
/// recipient; the shared secret must be kept confidential.
pub fn encapsulate(
    recipient_public_key: &MlKem768PublicKey,
) -> (MlKem768Ciphertext, MlKem768SharedSecret) {
    let (ciphertext, shared_secret) = recipient_public_key.encapsulate();
    (
        ciphertext,
        MlKem768SharedSecret(Zeroizing::new(shared_secret)),
    )
}

/// Decapsulate a ciphertext with the matching private key.
///
/// FIPS 203 ML-KEM decapsulation uses implicit rejection; callers should not
/// treat a returned shared secret as proof that a ciphertext was authentic.
pub fn decapsulate(
    recipient_private_key: &MlKem768PrivateKey,
    ciphertext: &MlKem768Ciphertext,
) -> MlKem768SharedSecret {
    MlKem768SharedSecret(Zeroizing::new(
        recipient_private_key.0.decapsulate(ciphertext),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_encapsulation_and_decapsulation_round_trip() {
        let (private_key, public_key) = generate_keypair();
        let (ciphertext, sender_secret) = encapsulate(&public_key);
        let receiver_secret = decapsulate(&private_key, &ciphertext);

        let secrets_match = sender_secret
            .with_bytes(|sender| receiver_secret.with_bytes(|receiver| sender == receiver));
        assert!(secrets_match);
    }
}
