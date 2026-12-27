//! Cryptographic material for Tenant Assertion v1 one-time challenges.
//!
//! This module creates 256-bit challenges and their SHA-256 lookup digests.
//! It deliberately does not issue challenges, persist them, choose expiry,
//! consume them, or authorize requests. Those operations must be performed
//! by the protected PostgreSQL transaction API.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Tenant Assertion v1 carries exactly 32 nonce bytes.
pub const CHALLENGE_LEN: usize = 32;

/// Approved maximum challenge lifetime; database issuance/consumption must
/// enforce this using database time, not an application clock.
pub const CHALLENGE_TTL_SECS: u64 = 60;

/// Opaque one-time challenge bytes and the digest used for protected lookup.
///
/// The raw value is returned to the caller once and must never be persisted
/// or logged. Persist only `digest`.
#[derive(Eq, PartialEq)]
pub struct ChallengeMaterial {
    raw: [u8; CHALLENGE_LEN],
    digest: [u8; CHALLENGE_LEN],
}

impl Drop for ChallengeMaterial {
    fn drop(&mut self) {
        self.raw.zeroize();
        self.digest.zeroize();
    }
}

impl ChallengeMaterial {
    /// Generate 256 bits from the operating system CSPRNG.
    pub fn generate() -> Result<Self, ChallengeGenerationError> {
        let mut raw = [0u8; CHALLENGE_LEN];
        if SystemRandom::new().fill(&mut raw).is_err() {
            raw.zeroize();
            return Err(ChallengeGenerationError);
        }
        let digest: [u8; CHALLENGE_LEN] = Sha256::digest(&raw).into();
        Ok(Self { raw, digest })
    }

    /// Exact bytes to place in the signed Tenant Assertion v1 nonce claim.
    /// The caller must transmit these once and must not log or persist them.
    pub fn nonce_bytes(&self) -> &[u8; CHALLENGE_LEN] {
        &self.raw
    }

    /// SHA-256 of the exact nonce bytes. This is the only value suitable for
    /// persistence in the protected challenge relation.
    pub fn digest(&self) -> &[u8; CHALLENGE_LEN] {
        &self.digest
    }
}

/// CSPRNG failure. No fallback to a weaker random source is provided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChallengeGenerationError;

impl std::fmt::Display for ChallengeGenerationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("operating-system cryptographic random generator failed")
    }
}

impl std::error::Error for ChallengeGenerationError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_v1_sized_nonce_and_sha256_digest() {
        let material = ChallengeMaterial::generate().expect("OS CSPRNG available");
        assert_eq!(material.nonce_bytes().len(), CHALLENGE_LEN);
        assert_eq!(
            material.digest(),
            <[u8; CHALLENGE_LEN]>::from(Sha256::digest(material.nonce_bytes())).as_ref()
        );
    }

    #[test]
    fn independent_challenges_have_distinct_raw_values_and_digests() {
        let first = ChallengeMaterial::generate().expect("OS CSPRNG available");
        let second = ChallengeMaterial::generate().expect("OS CSPRNG available");
        assert_ne!(first.nonce_bytes(), second.nonce_bytes());
        assert_ne!(first.digest(), second.digest());
    }

    #[test]
    fn v1_challenge_lifetime_is_bounded_to_assertion_maximum() {
        assert_eq!(CHALLENGE_TTL_SECS, 60);
    }
}
