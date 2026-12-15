//! Feature-gated HKDF-SHA-256 derivation for ML-KEM-768 shared secrets.
//!
//! This module derives key material only. It does not define a protocol,
//! encrypt application data, or authenticate messages.

use std::fmt;

use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use zeroize::Zeroizing;

use crate::ml_kem::MlKem768SharedSecret;

const DOMAIN_SEPARATOR: &[u8] = b"AEGIS-PQ/ML-KEM-768/HKDF-SHA-256/v1\0";
/// Maximum caller-supplied protocol context accepted by this API.
pub const MAX_CONTEXT_LENGTH: usize = 1024;
/// Maximum caller-supplied HKDF salt accepted by this API.
pub const MAX_SALT_LENGTH: usize = 1024;

/// Errors returned by the bounded ML-KEM-768 HKDF interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemKdfError {
    /// A protocol context must be provided to prevent accidental context-free use.
    EmptyContext,
    /// The caller-supplied context exceeds the documented bound.
    ContextTooLong,
    /// The caller-supplied salt exceeds the documented bound.
    SaltTooLong,
    /// HKDF rejected the output length (not expected for a 32-byte output).
    ExpandFailed,
}

impl fmt::Display for MlKemKdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyContext => f.write_str("protocol context must not be empty"),
            Self::ContextTooLong => f.write_str("protocol context exceeds 1024 bytes"),
            Self::SaltTooLong => f.write_str("HKDF salt exceeds 1024 bytes"),
            Self::ExpandFailed => f.write_str("HKDF-SHA-256 expansion failed"),
        }
    }
}

impl std::error::Error for MlKemKdfError {}

/// A 32-byte derived key value held in a zeroizing container.
///
/// This wrapper intentionally does not implement Debug, Clone, Copy, or
/// public byte-conversion traits. Scoped borrowing cannot prevent a caller
/// from deliberately copying or logging the borrowed bytes.
pub struct MlKem768DerivedKey(Zeroizing<[u8; 32]>);

impl MlKem768DerivedKey {
    /// Borrow the derived key for a narrowly scoped cryptographic operation.
    ///
    /// The closure must not retain, copy, or log the key bytes.
    pub fn with_bytes<R>(&self, operation: impl FnOnce(&[u8; 32]) -> R) -> R {
        operation(&self.0)
    }
}

/// Derive 32 bytes of key material from an ML-KEM-768 shared secret.
///
/// The salt is the protocol's HKDF salt (it may be empty where the protocol
/// specifies that). Context must be a non-empty, protocol-defined byte
/// string. A fixed legacy protocol domain separator is prepended to the context
/// before HKDF-Expand, preventing accidental cross-protocol reuse.
///
/// The returned bytes are generic key material, not an application-data
/// encryption or authentication service. The consuming protocol must define
/// its own key purpose, nonce rules, authentication, and lifecycle.
pub fn derive_key(
    shared_secret: &MlKem768SharedSecret,
    salt: &[u8],
    context: &[u8],
) -> Result<MlKem768DerivedKey, MlKemKdfError> {
    if context.is_empty() {
        return Err(MlKemKdfError::EmptyContext);
    }
    if context.len() > MAX_CONTEXT_LENGTH {
        return Err(MlKemKdfError::ContextTooLong);
    }
    if salt.len() > MAX_SALT_LENGTH {
        return Err(MlKemKdfError::SaltTooLong);
    }

    let mut info = Vec::with_capacity(DOMAIN_SEPARATOR.len() + context.len());
    info.extend_from_slice(DOMAIN_SEPARATOR);
    info.extend_from_slice(context);

    shared_secret.with_bytes(|ikm| {
        // Use only the normal extract-and-expand path. Do not construct a PRK
        // from caller-supplied bytes or clone the PRK.
        let salt = Salt::new(HKDF_SHA256, salt);
        let prk = salt.extract(ikm);
        let info_slices = [info.as_slice()];
        let okm = prk
            .expand(&info_slices, HKDF_SHA256)
            .map_err(|_| MlKemKdfError::ExpandFailed)?;
        let mut output = Zeroizing::new([0_u8; 32]);
        okm.fill(&mut output[..])
            .map_err(|_| MlKemKdfError::ExpandFailed)?;
        Ok(MlKem768DerivedKey(output))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml_kem::{encapsulate, generate_keypair};

    #[test]
    fn same_inputs_derive_the_same_key() {
        let (_private_key, public_key) = generate_keypair();
        let (_ciphertext, shared_secret) = encapsulate(&public_key);

        let first =
            derive_key(&shared_secret, b"protocol salt", b"application/v1").expect("valid context");
        let second =
            derive_key(&shared_secret, b"protocol salt", b"application/v1").expect("valid context");

        assert!(first.with_bytes(|a| second.with_bytes(|b| a == b)));
    }

    #[test]
    fn context_and_salt_are_bound_into_the_derived_key() {
        let (_private_key, public_key) = generate_keypair();
        let (_ciphertext, shared_secret) = encapsulate(&public_key);

        let baseline = derive_key(&shared_secret, b"salt-a", b"protocol-a").expect("valid context");
        let other_context =
            derive_key(&shared_secret, b"salt-a", b"protocol-b").expect("valid context");
        let other_salt =
            derive_key(&shared_secret, b"salt-b", b"protocol-a").expect("valid context");

        assert!(!baseline.with_bytes(|a| other_context.with_bytes(|b| a == b)));
        assert!(!baseline.with_bytes(|a| other_salt.with_bytes(|b| a == b)));
    }

    #[test]
    fn rejects_empty_or_oversized_context() {
        let (_private_key, public_key) = generate_keypair();
        let (_ciphertext, shared_secret) = encapsulate(&public_key);

        assert!(matches!(
            derive_key(&shared_secret, b"salt", b""),
            Err(MlKemKdfError::EmptyContext)
        ));
        let oversized = vec![b'x'; MAX_CONTEXT_LENGTH + 1];
        assert!(matches!(
            derive_key(&shared_secret, b"salt", &oversized),
            Err(MlKemKdfError::ContextTooLong)
        ));
        let oversized_salt = vec![b's'; MAX_SALT_LENGTH + 1];
        assert!(matches!(
            derive_key(&shared_secret, &oversized_salt, b"protocol/v1"),
            Err(MlKemKdfError::SaltTooLong)
        ));
    }

    #[test]
    fn matches_rfc5869_sha256_test_case_one() {
        // RFC 5869, Appendix A.1. This pins the HKDF-SHA-256 primitive
        // behavior used by the feature, apart from ML-KEM inputs.
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        struct Output42;
        impl aws_lc_rs::hkdf::KeyType for Output42 {
            fn len(&self) -> usize {
                42
            }
        }
        let salt = Salt::new(HKDF_SHA256, &salt);
        let prk = salt.extract(&ikm);
        let info_slices = [&info[..]];
        let okm = prk
            .expand(&info_slices, Output42)
            .expect("RFC 5869 output length");
        let mut output = [0_u8; 42];
        okm.fill(&mut output).expect("RFC 5869 output length");

        let expected =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        let actual: String = output.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(actual, expected);
    }
}
