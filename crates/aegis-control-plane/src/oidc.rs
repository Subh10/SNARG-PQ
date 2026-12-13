//! OIDC ID-token verification against an operator-supplied JWKS snapshot.
//!
//! The caller must issue and atomically consume a fresh, single-use nonce for
//! each authentication attempt. JWKS refresh is handled by replacing this
//! verifier with a newly validated snapshot; this module makes no network calls.

use std::fmt;

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;

use crate::tenant_session::{TenantSessionError, VerifiedOidcIdentity};

/// Verifies OIDC ID tokens for one configured issuer and client audience.
///
/// Only RS256 and ES256 are accepted. The deployment layer must obtain the
/// JWKS document from the configured issuer over trusted HTTPS.
pub struct OidcVerifier {
    issuer: String,
    audience: String,
    jwks: JwkSet,
}

impl OidcVerifier {
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        jwks_json: &str,
    ) -> Result<Self, OidcVerificationError> {
        let issuer = issuer.into();
        let audience = audience.into();
        if issuer.trim().is_empty() || audience.trim().is_empty() {
            return Err(OidcVerificationError::InvalidConfiguration);
        }
        let jwks: JwkSet =
            serde_json::from_str(jwks_json).map_err(|_| OidcVerificationError::InvalidJwks)?;
        if jwks.keys.is_empty() {
            return Err(OidcVerificationError::InvalidJwks);
        }
        Ok(Self {
            issuer,
            audience,
            jwks,
        })
    }

    /// Validates signature, issuer, audience, expiry and the caller's nonce.
    ///
    /// expected_nonce must be fresh and bound to this authentication attempt.
    /// The caller must atomically consume it after successful verification.
    pub fn verify_id_token(
        &self,
        token: &str,
        expected_nonce: &str,
    ) -> Result<VerifiedOidcIdentity, OidcVerificationError> {
        if token.trim().is_empty() || expected_nonce.is_empty() {
            return Err(OidcVerificationError::InvalidToken);
        }
        let header = decode_header(token).map_err(|_| OidcVerificationError::InvalidToken)?;
        if !matches!(header.alg, Algorithm::RS256 | Algorithm::ES256) {
            return Err(OidcVerificationError::UnsupportedAlgorithm);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or(OidcVerificationError::MissingKeyId)?;
        let jwk = self
            .jwks
            .keys
            .iter()
            .find(|key| key.common.key_id.as_deref() == Some(kid))
            .ok_or(OidcVerificationError::UnknownSigningKey)?;
        let key = DecodingKey::from_jwk(jwk).map_err(|_| OidcVerificationError::InvalidJwks)?;

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&[self.audience.as_str()]);
        validation.validate_exp = true;

        let claims = decode::<OidcClaims>(token, &key, &validation)
            .map_err(|_| OidcVerificationError::InvalidToken)?
            .claims;
        let audience_matches = match &claims.audience {
            serde_json::Value::String(value) => value == &self.audience,
            serde_json::Value::Array(values) => values
                .iter()
                .any(|value| value.as_str() == Some(&self.audience)),
            _ => false,
        };
        let multiple_audiences =
            matches!(&claims.audience, serde_json::Value::Array(values) if values.len() > 1);
        if claims.issuer != self.issuer
            || claims.subject.trim().is_empty()
            || claims.nonce != expected_nonce
            || claims.exp == 0
            || !audience_matches
            || (multiple_audiences && claims.azp.as_deref() != Some(self.audience.as_str()))
        {
            return Err(OidcVerificationError::InvalidClaims);
        }

        VerifiedOidcIdentity::from_verified_claims(claims.issuer, claims.subject)
            .map_err(|_: TenantSessionError| OidcVerificationError::InvalidClaims)
    }
}

#[derive(Debug, Deserialize)]
struct OidcClaims {
    #[serde(rename = "iss")]
    issuer: String,
    #[serde(rename = "sub")]
    subject: String,
    nonce: String,
    exp: u64,
    #[serde(rename = "aud")]
    audience: serde_json::Value,
    #[serde(default)]
    azp: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcVerificationError {
    InvalidConfiguration,
    InvalidJwks,
    InvalidToken,
    UnsupportedAlgorithm,
    MissingKeyId,
    UnknownSigningKey,
    InvalidClaims,
}

impl fmt::Display for OidcVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfiguration => "OIDC issuer and audience must be non-empty",
            Self::InvalidJwks => "OIDC JWKS document is invalid or has no usable keys",
            Self::InvalidToken => "OIDC ID token is invalid",
            Self::UnsupportedAlgorithm => "OIDC ID token signing algorithm is not allowed",
            Self::MissingKeyId => "OIDC ID token does not identify a signing key",
            Self::UnknownSigningKey => "OIDC ID token signing key is not present in the JWKS",
            Self::InvalidClaims => "OIDC ID token claims are invalid",
        })
    }
}

impl std::error::Error for OidcVerificationError {}

#[cfg(test)]
mod tests {
    use super::*;

    const JWKS: &str = r#"{ "keys": [{ "kty": "RSA", "kid": "known", "n": "AQ", "e": "AQ" }] }"#;

    #[test]
    fn rejects_empty_issuer_or_audience() {
        assert!(matches!(
            OidcVerifier::new("", "client", JWKS),
            Err(OidcVerificationError::InvalidConfiguration)
        ));
        assert!(matches!(
            OidcVerifier::new("https://issuer.example", " ", JWKS),
            Err(OidcVerificationError::InvalidConfiguration)
        ));
    }

    #[test]
    fn rejects_invalid_or_empty_jwks() {
        assert!(matches!(
            OidcVerifier::new("https://issuer.example", "client", "not-json"),
            Err(OidcVerificationError::InvalidJwks)
        ));
        assert!(matches!(
            OidcVerifier::new("https://issuer.example", "client", r#"{ "keys": [] }"#),
            Err(OidcVerificationError::InvalidJwks)
        ));
    }

    #[test]
    fn rejects_unsupported_algorithm_before_key_lookup() {
        let verifier = OidcVerifier::new("https://issuer.example", "client", JWKS).unwrap();
        let token =
            "eyJhbGciOiJIUzI1NiIsImtpZCI6Imtub3duIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyIn0.signature";
        assert!(matches!(
            verifier.verify_id_token(token, "nonce"),
            Err(OidcVerificationError::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn rejects_unknown_signing_key() {
        let verifier = OidcVerifier::new("https://issuer.example", "client", JWKS).unwrap();
        let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6InVua25vd24iLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJ1c2VyIn0.signature";
        assert!(matches!(
            verifier.verify_id_token(token, "nonce"),
            Err(OidcVerificationError::UnknownSigningKey)
        ));
    }
}
