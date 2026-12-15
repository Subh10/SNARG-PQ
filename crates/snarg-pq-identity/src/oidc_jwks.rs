//! Concrete OIDC JWT signature verification against a fixed, issuer-bound JWKS URL.
//!
//! This verifier intentionally supports RS256 only. It does not perform OIDC
//! discovery, follow redirects, accept caller-provided keys, or trust token
//! header URLs. JWKS are fetched from operator-configured HTTPS endpoints.
//! SPIFFE/SVID certificate verification is a separate implementation track.

use crate::federation::{
    FederationError, OidcClaims, OidcTrustPolicy, validate_oidc_claims_after_signature_verification,
};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse},
};
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;

const MAX_JWKS_BYTES: usize = 1_048_576;
const MAX_TOKEN_BYTES: usize = 65_536;

fn is_acceptable_rs256_signing_key(jwk: &Jwk) -> bool {
    matches!(&jwk.algorithm, AlgorithmParameters::RSA(_))
        && matches!(
            &jwk.common.public_key_use,
            None | Some(PublicKeyUse::Signature)
        )
        && matches!(&jwk.common.key_algorithm, None | Some(KeyAlgorithm::RS256))
        && jwk
            .common
            .key_operations
            .as_ref()
            .is_none_or(|operations| operations.contains(&KeyOperations::Verify))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OidcVerificationError {
    InvalidConfiguration,
    TokenTooLarge,
    MalformedToken,
    UnsupportedAlgorithm,
    MissingKeyId,
    KeyNotFound,
    InvalidJwks,
    JwksFetchFailed,
    SignatureOrRegisteredClaimInvalid,
    InvalidAudience,
    InvalidIssuedAt,
    Claims(FederationError),
}

#[derive(Clone, Debug)]
pub struct OidcJwksVerifier {
    policy: OidcTrustPolicy,
    jwks_url: reqwest::Url,
    client: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct VerifiedJwtClaims {
    iss: String,
    sub: String,
    aud: Value,
    exp: i64,
    iat: Option<i64>,
    nbf: Option<i64>,
    nonce: Option<String>,
    azp: Option<String>,
}

impl OidcJwksVerifier {
    /// Build a verifier using an operator-configured HTTPS JWKS endpoint.
    /// Redirects are disabled to prevent endpoint redirection/SSRF surprises.
    pub fn new(policy: OidcTrustPolicy, jwks_url: &str) -> Result<Self, OidcVerificationError> {
        if policy.issuer.trim().is_empty()
            || policy.audience.trim().is_empty()
            || policy.allowed_clock_skew_seconds < 0
            || policy.maximum_token_age_seconds <= 0
        {
            return Err(OidcVerificationError::InvalidConfiguration);
        }

        let url = reqwest::Url::parse(jwks_url)
            .map_err(|_| OidcVerificationError::InvalidConfiguration)?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(OidcVerificationError::InvalidConfiguration);
        }

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(3))
            .build()
            .map_err(|_| OidcVerificationError::InvalidConfiguration)?;

        Ok(Self {
            policy,
            jwks_url: url,
            client,
        })
    }

    /// Verify a compact JWT signature and registered claims, then apply the
    /// stricter SNARG-PQ issuer/audience/age/nonce policy.
    ///
    /// The JWKS URL is fixed at construction; token header key-location hints
    /// are never consulted. JWKS are fetched per verification for this first
    /// implementation; bounded caching and rotation policy require a separately
    /// reviewed design.
    pub async fn verify(
        &self,
        compact_jwt: &str,
        expected_nonce: Option<&str>,
        now_unix: i64,
    ) -> Result<OidcClaims, OidcVerificationError> {
        if compact_jwt.len() > MAX_TOKEN_BYTES {
            return Err(OidcVerificationError::TokenTooLarge);
        }

        let header =
            decode_header(compact_jwt).map_err(|_| OidcVerificationError::MalformedToken)?;
        if header.alg != Algorithm::RS256 {
            return Err(OidcVerificationError::UnsupportedAlgorithm);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|v| !v.is_empty())
            .ok_or(OidcVerificationError::MissingKeyId)?;

        let mut response = self
            .client
            .get(self.jwks_url.clone())
            .send()
            .await
            .map_err(|_| OidcVerificationError::JwksFetchFailed)?;
        if !response.status().is_success() {
            return Err(OidcVerificationError::JwksFetchFailed);
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_JWKS_BYTES as u64)
        {
            return Err(OidcVerificationError::InvalidJwks);
        }

        // Enforce the limit while receiving chunks, not after buffering the
        // complete response. This also covers responses without Content-Length.
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| OidcVerificationError::JwksFetchFailed)?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_JWKS_BYTES {
                return Err(OidcVerificationError::InvalidJwks);
            }
            bytes.extend_from_slice(&chunk);
        }

        let jwks: JwkSet =
            serde_json::from_slice(&bytes).map_err(|_| OidcVerificationError::InvalidJwks)?;
        let jwk = jwks.find(kid).ok_or(OidcVerificationError::KeyNotFound)?;
        if !is_acceptable_rs256_signing_key(jwk) {
            return Err(OidcVerificationError::InvalidJwks);
        }
        let key = DecodingKey::from_jwk(jwk).map_err(|_| OidcVerificationError::InvalidJwks)?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.algorithms = vec![Algorithm::RS256];
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.validate_aud = false;
        validation.leeway = self.policy.allowed_clock_skew_seconds as u64;
        validation.required_spec_claims = ["exp".to_owned()].into_iter().collect();

        let decoded = decode::<VerifiedJwtClaims>(compact_jwt, &key, &validation)
            .map_err(|_| OidcVerificationError::SignatureOrRegisteredClaimInvalid)?;
        let claims = decoded.claims;
        let issued_at = claims.iat.ok_or(OidcVerificationError::InvalidIssuedAt)?;
        let audiences = match claims.aud {
            Value::String(aud) => vec![aud],
            Value::Array(values) => values
                .into_iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .ok_or(OidcVerificationError::InvalidAudience)?,
            _ => return Err(OidcVerificationError::InvalidAudience),
        };

        let validated = OidcClaims {
            issuer: claims.iss,
            subject: claims.sub,
            audiences,
            authorized_party: claims.azp,
            issued_at,
            not_before: claims.nbf,
            expires_at: claims.exp,
            nonce: claims.nonce,
        };
        validate_oidc_claims_after_signature_verification(
            &validated,
            &self.policy,
            expected_nonce,
            now_unix,
        )
        .map_err(OidcVerificationError::Claims)?;

        Ok(validated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> OidcTrustPolicy {
        OidcTrustPolicy {
            issuer: "https://issuer.example/".into(),
            audience: "snarg-pq-api".into(),
            allowed_clock_skew_seconds: 30,
            maximum_token_age_seconds: 300,
            require_nonce: true,
        }
    }

    fn jwk_with_metadata(metadata: &str) -> Jwk {
        let json = format!(r#"{{"kty":"RSA","kid":"test-key","n":"AQAB","e":"AQAB"{metadata}}}"#);
        serde_json::from_str::<Jwk>(&json).expect("test JWK parses")
    }

    #[test]
    fn accepts_rsa_rs256_key_with_verify_operation() {
        let jwk = jwk_with_metadata(r#","use":"sig","alg":"RS256","key_ops":["verify"]"#);
        assert!(is_acceptable_rs256_signing_key(&jwk));
    }

    #[test]
    fn rejects_key_ops_without_verify() {
        let jwk = jwk_with_metadata(r#","key_ops":["sign"]"#);
        assert!(!is_acceptable_rs256_signing_key(&jwk));
    }

    #[test]
    fn rejects_key_ops_for_encryption() {
        let jwk = jwk_with_metadata(r#","use":"enc","key_ops":["encrypt"]"#);
        assert!(!is_acceptable_rs256_signing_key(&jwk));
    }

    #[test]
    fn rejects_key_algorithm_conflicting_with_rs256() {
        let jwk = jwk_with_metadata(r#","alg":"RS512""#);
        assert!(!is_acceptable_rs256_signing_key(&jwk));
    }

    #[test]
    fn rejects_non_https_jwks_endpoint() {
        assert!(matches!(
            OidcJwksVerifier::new(policy(), "http://issuer.example/jwks"),
            Err(OidcVerificationError::InvalidConfiguration)
        ));
    }

    #[test]
    fn rejects_jwks_endpoint_with_userinfo() {
        assert!(matches!(
            OidcJwksVerifier::new(policy(), "https://user:pass@issuer.example/jwks"),
            Err(OidcVerificationError::InvalidConfiguration)
        ));
    }

    #[test]
    fn accepts_fixed_https_jwks_endpoint() {
        assert!(OidcJwksVerifier::new(policy(), "https://issuer.example/jwks").is_ok());
    }
}
