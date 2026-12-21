//! Cryptographic material for one OIDC Authorization Code + PKCE login attempt.
//!
//! This module creates and validates transaction values only. It does not
//! persist them, bind them to a browser session, consume them atomically, or
//! exchange authorization codes. A production adapter MUST store each
//! transaction server-side, bind it to the initiating browser session, enforce
//! a short TTL, and atomically consume it exactly once before code exchange.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const MIN_TTL_SECONDS: u64 = 60;
const MAX_TTL_SECONDS: u64 = 600;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcLoginTransaction {
    state: String,
    nonce: String,
    pkce_verifier: String,
    pkce_challenge: String,
    expires_at_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OidcLoginTransactionError {
    InvalidTtl,
    Expired,
    StateMismatch,
}

impl OidcLoginTransaction {
    /// Generate independent unpredictable state, nonce, and PKCE verifier
    /// values. Two UUIDv4 values are concatenated per value to provide 256
    /// random bits and a PKCE verifier within RFC 7636's allowed length.
    pub fn new(now_unix: u64, ttl_seconds: u64) -> Result<Self, OidcLoginTransactionError> {
        if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl_seconds) {
            return Err(OidcLoginTransactionError::InvalidTtl);
        }
        let expires_at_unix = now_unix
            .checked_add(ttl_seconds)
            .ok_or(OidcLoginTransactionError::InvalidTtl)?;
        let state = random_token();
        let nonce = random_token();
        let pkce_verifier = random_token();
        let digest = Sha256::digest(pkce_verifier.as_bytes());
        let pkce_challenge = URL_SAFE_NO_PAD.encode(digest);

        Ok(Self { state, nonce, pkce_verifier, pkce_challenge, expires_at_unix })
    }

    pub fn state(&self) -> &str { &self.state }
    pub fn nonce(&self) -> &str { &self.nonce }
    pub fn pkce_verifier(&self) -> &str { &self.pkce_verifier }
    pub fn pkce_challenge(&self) -> &str { &self.pkce_challenge }
    pub fn expires_at_unix(&self) -> u64 { self.expires_at_unix }

    /// Check callback state in constant time and enforce the transaction TTL.
    /// The caller must still atomically consume the stored transaction.
    pub fn validate_callback_state(
        &self,
        received_state: &str,
        now_unix: u64,
    ) -> Result<(), OidcLoginTransactionError> {
        if now_unix >= self.expires_at_unix {
            return Err(OidcLoginTransactionError::Expired);
        }
        if self.state.as_bytes().ct_eq(received_state.as_bytes()).unwrap_u8() != 1 {
            return Err(OidcLoginTransactionError::StateMismatch);
        }
        Ok(())
    }
}

fn random_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_independent_values_and_valid_s256_challenge() {
        let tx = OidcLoginTransaction::new(1_000, 300).unwrap();
        assert_eq!(tx.state().len(), 64);
        assert_eq!(tx.nonce().len(), 64);
        assert_eq!(tx.pkce_verifier().len(), 64);
        assert_ne!(tx.state(), tx.nonce());
        assert_ne!(tx.state(), tx.pkce_verifier());
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(tx.pkce_verifier().as_bytes()));
        assert_eq!(tx.pkce_challenge(), expected);
        assert_eq!(tx.expires_at_unix(), 1_300);
    }

    #[test]
    fn validates_state_and_rejects_mismatch_or_expiry() {
        let tx = OidcLoginTransaction::new(1_000, 60).unwrap();
        assert_eq!(tx.validate_callback_state(tx.state(), 1_001), Ok(()));
        assert_eq!(
            tx.validate_callback_state("attacker-controlled", 1_001),
            Err(OidcLoginTransactionError::StateMismatch)
        );
        assert_eq!(
            tx.validate_callback_state(tx.state(), 1_060),
            Err(OidcLoginTransactionError::Expired)
        );
    }

    #[test]
    fn rejects_ttl_outside_policy_and_overflow() {
        assert_eq!(OidcLoginTransaction::new(1_000, 59), Err(OidcLoginTransactionError::InvalidTtl));
        assert_eq!(OidcLoginTransaction::new(1_000, 601), Err(OidcLoginTransactionError::InvalidTtl));
        assert_eq!(OidcLoginTransaction::new(u64::MAX - 10, 60), Err(OidcLoginTransactionError::InvalidTtl));
    }
}
