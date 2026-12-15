//! Feature-gated authenticated encryption using AES-256-GCM-SIV.
//!
//! This is a primitive API, not a complete messaging protocol. Callers remain
//! responsible for peer authentication, replay protection, framing, and
//! protocol-level key/nonce lifecycle. Nonces are generated internally for
//! each seal operation and must be transmitted with the ciphertext.

use std::fmt;

use aes_gcm_siv::{
    Aes256GcmSiv, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::ml_kem_kdf::MlKem768DerivedKey;

const DOMAIN_SEPARATOR: &[u8] = b"AEGIS-PQ/ML-KEM-768/AES-256-GCM-SIV/v1\0";
const NONCE_LENGTH: usize = 12;

/// Errors returned by the AES-256-GCM-SIV interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemAeadError {
    /// The backend rejected an encryption operation.
    EncryptionFailed,
    /// Authentication failed, or ciphertext was malformed.
    AuthenticationFailed,
}

impl fmt::Display for MlKemAeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncryptionFailed => f.write_str("AES-256-GCM-SIV encryption failed"),
            Self::AuthenticationFailed => f.write_str("AES-256-GCM-SIV authentication failed"),
        }
    }
}

impl std::error::Error for MlKemAeadError {}

/// Authenticated ciphertext plus the 96-bit nonce required to open it.
///
/// The nonce is public and must accompany the ciphertext. This type is not a
/// versioned wire format and intentionally does not define serialization.
pub struct MlKemAeadCiphertext {
    nonce: [u8; NONCE_LENGTH],
    ciphertext: Vec<u8>,
}

impl MlKemAeadCiphertext {
    /// Reconstruct a ciphertext received from a transport.
    ///
    /// The caller must preserve the nonce and ciphertext bytes exactly. Any
    /// tampering is detected by open.
    pub fn from_parts(nonce: [u8; NONCE_LENGTH], ciphertext: Vec<u8>) -> Self {
        Self { nonce, ciphertext }
    }

    /// Return the public nonce that must be transmitted with this ciphertext.
    pub fn nonce(&self) -> &[u8; NONCE_LENGTH] {
        &self.nonce
    }

    /// Return the authenticated ciphertext bytes, including the GCM-SIV tag.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Consume this value into its public transport components.
    pub fn into_parts(self) -> ([u8; NONCE_LENGTH], Vec<u8>) {
        (self.nonce, self.ciphertext)
    }
}

/// Authenticated plaintext held in a zeroizing allocation.
///
/// Plaintext is available only through a scoped borrow. The closure must not
/// retain, copy, or log the plaintext bytes.
pub struct MlKemAeadPlaintext(Zeroizing<Vec<u8>>);

impl MlKemAeadPlaintext {
    /// Borrow authenticated plaintext for a narrowly scoped operation.
    pub fn with_bytes<R>(&self, operation: impl FnOnce(&[u8]) -> R) -> R {
        operation(self.0.as_slice())
    }
}

/// Encrypt a message with AES-256-GCM-SIV using an HKDF-derived key.
///
/// A fresh random 96-bit nonce is generated internally and returned alongside
/// the ciphertext. associated_data is authenticated but not encrypted.
/// The fixed legacy protocol domain separator is prepended to the caller's AAD.
///
/// AES-GCM-SIV is nonce-misuse-resistant, not nonce-misuse-proof. Callers
/// should still use a fresh nonce for every message and must not rely on this
/// primitive for replay protection or peer authentication.
pub fn seal(
    key: &MlKem768DerivedKey,
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<MlKemAeadCiphertext, MlKemAeadError> {
    let nonce = Nonce::generate();
    let nonce_bytes: [u8; NONCE_LENGTH] = nonce.into();

    let mut aad = Vec::with_capacity(DOMAIN_SEPARATOR.len() + associated_data.len());
    aad.extend_from_slice(DOMAIN_SEPARATOR);
    aad.extend_from_slice(associated_data);

    key.with_bytes(|key_bytes| {
        let cipher = Aes256GcmSiv::new_from_slice(key_bytes)
            .expect("AES-256-GCM-SIV accepts exactly 32 key bytes");
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| MlKemAeadError::EncryptionFailed)?;

        Ok(MlKemAeadCiphertext {
            nonce: nonce_bytes,
            ciphertext,
        })
    })
}

/// Authenticate and decrypt a message.
///
/// No plaintext is returned on authentication failure. Successfully opened
/// plaintext is held in a zeroizing allocation and exposed through
/// MlKemAeadPlaintext::with_bytes.
pub fn open(
    key: &MlKem768DerivedKey,
    associated_data: &[u8],
    ciphertext: &MlKemAeadCiphertext,
) -> Result<MlKemAeadPlaintext, MlKemAeadError> {
    let nonce: Nonce = ciphertext.nonce.into();
    let mut aad = Vec::with_capacity(DOMAIN_SEPARATOR.len() + associated_data.len());
    aad.extend_from_slice(DOMAIN_SEPARATOR);
    aad.extend_from_slice(associated_data);

    key.with_bytes(|key_bytes| {
        let cipher = Aes256GcmSiv::new_from_slice(key_bytes)
            .expect("AES-256-GCM-SIV accepts exactly 32 key bytes");
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| MlKemAeadError::AuthenticationFailed)?;

        Ok(MlKemAeadPlaintext(Zeroizing::new(plaintext)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ml_kem::{decapsulate, encapsulate, generate_keypair},
        ml_kem_kdf::derive_key,
    };

    fn test_key() -> MlKem768DerivedKey {
        let (_private_key, public_key) = generate_keypair();
        let (_kem_ciphertext, shared_secret) = encapsulate(&public_key);
        derive_key(&shared_secret, b"test salt", b"test/aead/v1").expect("derive test key")
    }

    #[test]
    fn ml_kem_hkdf_aead_round_trip() {
        let (private_key, public_key) = generate_keypair();
        let (kem_ciphertext, sender_secret) = encapsulate(&public_key);
        let receiver_secret = decapsulate(&private_key, &kem_ciphertext);
        let sender_key = derive_key(
            &sender_secret,
            b"SNARG-PQ test salt",
            b"test/application/v1",
        )
        .expect("derive sender key");
        let receiver_key = derive_key(
            &receiver_secret,
            b"SNARG-PQ test salt",
            b"test/application/v1",
        )
        .expect("derive receiver key");

        let sealed = seal(&sender_key, b"header/v1", b"authenticated payload").expect("seal");
        let opened = open(&receiver_key, b"header/v1", &sealed).expect("open");
        assert!(opened.with_bytes(|bytes| bytes == b"authenticated payload"));
    }

    #[test]
    fn tampered_ciphertext_and_associated_data_are_rejected() {
        let key = test_key();
        let sealed = seal(&key, b"header/v1", b"secret payload").expect("seal");
        assert!(matches!(
            open(&key, b"header/v2", &sealed),
            Err(MlKemAeadError::AuthenticationFailed)
        ));

        let (nonce, mut bytes) = sealed.into_parts();
        bytes[0] ^= 1;
        let tampered = MlKemAeadCiphertext::from_parts(nonce, bytes);
        assert!(matches!(
            open(&key, b"header/v1", &tampered),
            Err(MlKemAeadError::AuthenticationFailed)
        ));
    }

    #[test]
    fn tampered_nonce_is_rejected() {
        let key = test_key();
        let sealed = seal(&key, b"header", b"payload").expect("seal");
        let (mut nonce, bytes) = sealed.into_parts();
        nonce[0] ^= 1;
        let tampered = MlKemAeadCiphertext::from_parts(nonce, bytes);

        assert!(matches!(
            open(&key, b"header", &tampered),
            Err(MlKemAeadError::AuthenticationFailed)
        ));
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let key = test_key();
        let sealed = seal(&key, b"empty-message", b"").expect("seal empty message");
        let opened = open(&key, b"empty-message", &sealed).expect("open empty message");
        assert!(opened.with_bytes(|bytes| bytes.is_empty()));
    }

    #[test]
    fn rejects_empty_and_truncated_ciphertexts() {
        let key = test_key();

        for malformed in [Vec::new(), vec![0_u8; 1], vec![0_u8; 15]] {
            let ciphertext = MlKemAeadCiphertext::from_parts([0_u8; NONCE_LENGTH], malformed);
            assert!(matches!(
                open(&key, b"header", &ciphertext),
                Err(MlKemAeadError::AuthenticationFailed)
            ));
        }
    }

    #[test]
    fn rejects_ciphertext_when_opened_with_a_different_key() {
        let sender_key = test_key();
        let unrelated_key = test_key();
        let sealed = seal(&sender_key, b"header", b"payload").expect("seal");

        assert!(matches!(
            open(&unrelated_key, b"header", &sealed),
            Err(MlKemAeadError::AuthenticationFailed)
        ));
    }

    #[test]
    fn tag_tampering_is_rejected() {
        let key = test_key();
        let sealed = seal(&key, b"header", b"payload").expect("seal");
        let (nonce, mut bytes) = sealed.into_parts();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let tampered = MlKemAeadCiphertext::from_parts(nonce, bytes);

        assert!(matches!(
            open(&key, b"header", &tampered),
            Err(MlKemAeadError::AuthenticationFailed)
        ));
    }

    #[test]
    fn separate_seal_calls_generate_distinct_nonces() {
        let key = test_key();
        let first = seal(&key, b"header", b"same payload").expect("first seal");
        let second = seal(&key, b"header", b"same payload").expect("second seal");

        assert_ne!(first.nonce(), second.nonce());
    }

    #[test]
    fn binary_payload_round_trips_without_modification() {
        let key = test_key();
        let payload = [0_u8, 0xff, 0x00, 0x80, 0x41, 0x0a, 0x7f];
        let sealed = seal(&key, b"binary/header", &payload).expect("seal");
        let opened = open(&key, b"binary/header", &sealed).expect("open");

        assert!(opened.with_bytes(|bytes| bytes == payload));
    }

    #[test]
    fn ciphertext_round_trip_through_public_parts() {
        let key = test_key();
        let sealed = seal(&key, b"metadata", b"payload").expect("seal");
        let (nonce, bytes) = sealed.into_parts();
        let received = MlKemAeadCiphertext::from_parts(nonce, bytes);
        let opened = open(&key, b"metadata", &received).expect("open");
        assert!(opened.with_bytes(|value| value == b"payload"));
    }
}
