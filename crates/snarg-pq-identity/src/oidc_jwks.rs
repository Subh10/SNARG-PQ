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
use std::{sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::Instant};

const MAX_JWKS_BYTES: usize = 1_048_576;
const MAX_TOKEN_BYTES: usize = 65_536;
const DEFAULT_JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const UNKNOWN_KID_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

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
    cache: Arc<Mutex<JwksCache>>,
    cache_ttl: Duration,
    unknown_kid_refresh_cooldown: Duration,
}

#[derive(Debug, Default)]
struct JwksCache {
    bytes: Option<Vec<u8>>,
    expires_at: Option<Instant>,
    last_unknown_kid_refresh: Option<Instant>,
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
            cache: Arc::new(Mutex::new(JwksCache::default())),
            cache_ttl: DEFAULT_JWKS_CACHE_TTL,
            unknown_kid_refresh_cooldown: UNKNOWN_KID_REFRESH_COOLDOWN,
        })
    }

    /// Verify a compact JWT signature and registered claims, then apply the
    /// stricter SNARG-PQ issuer/audience/age/nonce policy.
    ///
    /// The JWKS URL is fixed at construction; token header key-location hints
    /// are never consulted. JWKS documents are cached for a bounded five-minute
    /// TTL. Unknown `kid` values trigger at most one forced refresh every 30
    /// seconds per verifier. Expired-cache refresh failures fail closed; stale
    /// signing keys are never used as an outage fallback.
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
        if header.kid.as_deref().is_none_or(str::is_empty) {
            return Err(OidcVerificationError::MissingKeyId);
        }

        let kid = header.kid.as_deref().expect("kid checked above");
        let bytes = self.jwks_for_kid(kid).await?;
        self.verify_compact_jwt_with_jwks(compact_jwt, expected_nonce, now_unix, &bytes)
    }

    async fn jwks_for_kid(&self, kid: &str) -> Result<Vec<u8>, OidcVerificationError> {
        // Serialize refreshes per verifier instance. Holding this async lock
        // across the bounded request coalesces concurrent misses.
        let mut cache = self.cache.lock().await;
        let now = Instant::now();
        let cache_is_fresh = cache.expires_at.is_some_and(|expires_at| expires_at > now);

        if cache_is_fresh {
            let bytes = cache
                .bytes
                .as_ref()
                .ok_or(OidcVerificationError::InvalidJwks)?;
            let jwks: JwkSet =
                serde_json::from_slice(bytes).map_err(|_| OidcVerificationError::InvalidJwks)?;
            if jwks.find(kid).is_some() {
                return Ok(bytes.clone());
            }
            let refresh_is_throttled = cache
                .last_unknown_kid_refresh
                .is_some_and(|last| now.duration_since(last) < self.unknown_kid_refresh_cooldown);
            if refresh_is_throttled {
                return Ok(bytes.clone());
            }
            // Record the attempt before awaiting the network. A failed refresh
            // must also be throttled, otherwise attacker-chosen unknown kids can
            // turn an issuer outage into an outbound-request amplification loop.
            cache.last_unknown_kid_refresh = Some(now);
            let bytes = self.fetch_jwks().await?;
            let _: JwkSet =
                serde_json::from_slice(&bytes).map_err(|_| OidcVerificationError::InvalidJwks)?;
            cache.bytes = Some(bytes.clone());
            cache.expires_at = Some(Instant::now() + self.cache_ttl);
            return Ok(bytes);
        }

        // Cold or expired cache: never use stale keys if refresh fails.
        let bytes = self.fetch_jwks().await?;
        let _: JwkSet =
            serde_json::from_slice(&bytes).map_err(|_| OidcVerificationError::InvalidJwks)?;
        cache.bytes = Some(bytes.clone());
        cache.expires_at = Some(Instant::now() + self.cache_ttl);
        cache.last_unknown_kid_refresh = None;
        Ok(bytes)
    }

    async fn fetch_jwks(&self) -> Result<Vec<u8>, OidcVerificationError> {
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
        // Enforce the limit while streaming, including absent Content-Length.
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
        Ok(bytes)
    }

    fn verify_compact_jwt_with_jwks(
        &self,
        compact_jwt: &str,
        expected_nonce: Option<&str>,
        now_unix: i64,
        jwks_bytes: &[u8],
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
        let jwks: JwkSet =
            serde_json::from_slice(jwks_bytes).map_err(|_| OidcVerificationError::InvalidJwks)?;
        let jwk = jwks.find(kid).ok_or(OidcVerificationError::KeyNotFound)?;
        if !is_acceptable_rs256_signing_key(jwk) {
            return Err(OidcVerificationError::InvalidJwks);
        }
        let key = DecodingKey::from_jwk(jwk).map_err(|_| OidcVerificationError::InvalidJwks)?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.algorithms = vec![Algorithm::RS256];
        // Verify the signature and required claim shape here. Time-based
        // checks are applied immediately below through the explicit now_unix
        // value so verification is deterministic and uses one clock source.
        validation.validate_exp = false;
        validation.validate_nbf = false;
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

    #[derive(serde::Serialize)]
    struct TestClaims {
        iss: String,
        sub: String,
        aud: String,
        exp: i64,
        iat: i64,
        nbf: i64,
        nonce: String,
    }

    fn test_material() -> (jsonwebtoken::EncodingKey, String) {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use rand::rngs::OsRng;
        use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
        let private = RsaPrivateKey::new(&mut OsRng, 2048).expect("generate test RSA key");
        let public = private.to_public_key();
        let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA", "kid": "test-key", "use": "sig",
                "alg": "RS256", "key_ops": ["verify"], "n": n, "e": e
            }]
        })
        .to_string();
        let der = private.to_pkcs1_der().expect("encode test private key");
        (
            jsonwebtoken::EncodingKey::from_rsa_der(der.as_bytes()),
            jwks,
        )
    }

    fn signed_test_token(
        key: &jsonwebtoken::EncodingKey,
        kid: &str,
        overrides: impl FnOnce(&mut TestClaims),
    ) -> String {
        use jsonwebtoken::{Header, encode};
        let mut claims = TestClaims {
            iss: "https://issuer.example/".into(),
            sub: "subject-123".into(),
            aud: "snarg-pq-api".into(),
            exp: 1_700_000_300,
            iat: 1_700_000_000,
            nbf: 1_700_000_000,
            nonce: "nonce-abc".into(),
        };
        overrides(&mut claims);
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.into());
        encode(&header, &claims, key).expect("sign test JWT")
    }

    fn test_verifier() -> OidcJwksVerifier {
        OidcJwksVerifier::new(policy(), "https://issuer.example/jwks").unwrap()
    }

    #[test]
    fn verifies_real_rs256_signature_and_valid_oidc_claims() {
        let (key, jwks) = test_material();
        let token = signed_test_token(&key, "test-key", |_| {});
        let claims = test_verifier()
            .verify_compact_jwt_with_jwks(&token, Some("nonce-abc"), 1_700_000_100, jwks.as_bytes())
            .unwrap();
        assert_eq!(claims.subject, "subject-123");
    }

    #[test]
    fn rejects_tampered_jwt_signature() {
        let (key, jwks) = test_material();
        let token = signed_test_token(&key, "test-key", |_| {});
        let mut parts = token.split('.').map(str::to_owned).collect::<Vec<_>>();
        let first = parts[2].as_bytes()[0];
        parts[2].replace_range(0..1, if first == b'A' { "B" } else { "A" });
        let forged = parts.join(".");
        assert!(matches!(
            test_verifier().verify_compact_jwt_with_jwks(
                &forged,
                Some("nonce-abc"),
                1_700_000_100,
                jwks.as_bytes()
            ),
            Err(OidcVerificationError::SignatureOrRegisteredClaimInvalid)
        ));
    }

    #[test]
    fn rejects_unknown_jwk_key_id() {
        let (key, jwks) = test_material();
        let token = signed_test_token(&key, "unknown-key", |_| {});
        assert!(matches!(
            test_verifier().verify_compact_jwt_with_jwks(
                &token,
                Some("nonce-abc"),
                1_700_000_100,
                jwks.as_bytes()
            ),
            Err(OidcVerificationError::KeyNotFound)
        ));
    }

    #[test]
    fn rejects_expired_signed_token() {
        let (key, jwks) = test_material();
        let token = signed_test_token(&key, "test-key", |c| c.exp = 1_700_000_050);
        assert!(matches!(
            test_verifier().verify_compact_jwt_with_jwks(
                &token,
                Some("nonce-abc"),
                1_700_000_100,
                jwks.as_bytes()
            ),
            Err(OidcVerificationError::Claims(FederationError::TokenExpired))
        ));
    }

    #[test]
    fn rejects_wrong_issuer_audience_and_nonce_after_signature_verification() {
        let (key, jwks) = test_material();
        let verifier = test_verifier();
        let issuer = signed_test_token(&key, "test-key", |c| {
            c.iss = "https://attacker.example/".into()
        });
        assert!(matches!(
            verifier.verify_compact_jwt_with_jwks(
                &issuer,
                Some("nonce-abc"),
                1_700_000_100,
                jwks.as_bytes()
            ),
            Err(OidcVerificationError::Claims(
                FederationError::IssuerMismatch
            ))
        ));
        let audience = signed_test_token(&key, "test-key", |c| c.aud = "other-api".into());
        assert!(matches!(
            verifier.verify_compact_jwt_with_jwks(
                &audience,
                Some("nonce-abc"),
                1_700_000_100,
                jwks.as_bytes()
            ),
            Err(OidcVerificationError::Claims(
                FederationError::AudienceMismatch
            ))
        ));
        let nonce = signed_test_token(&key, "test-key", |c| c.nonce = "wrong".into());
        assert!(matches!(
            verifier.verify_compact_jwt_with_jwks(
                &nonce,
                Some("nonce-abc"),
                1_700_000_100,
                jwks.as_bytes()
            ),
            Err(OidcVerificationError::Claims(
                FederationError::NonceMismatch
            ))
        ));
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

    fn spawn_http_responses(
        responses: Vec<Vec<u8>>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
            thread,
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("read test server address");
        let request_count = Arc::new(AtomicUsize::new(0));
        let server_count = Arc::clone(&request_count);
        thread::spawn(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut request = Vec::new();
                let mut byte = [0_u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) | Err(_) => return,
                        Ok(_) => request.push(byte[0]),
                    }
                }
                server_count.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        });
        (format!("http://{address}/jwks"), request_count)
    }

    fn spawn_http_response(response: Vec<u8>) -> String {
        spawn_http_responses(vec![response]).0
    }

    fn http_response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut response =
            format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n").into_bytes();
        response.extend_from_slice(body);
        response
    }

    #[tokio::test]
    async fn reuses_cached_jwks_for_known_key_ids() {
        let (key, jwks) = test_material();
        let response = http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            jwks.as_bytes(),
        );
        let (url, requests) = spawn_http_responses(vec![response]);
        let mut verifier = test_verifier();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();
        let token = signed_test_token(&key, "test-key", |_| {});
        verifier
            .verify(&token, Some("nonce-abc"), 1_700_000_100)
            .await
            .unwrap();
        verifier
            .verify(&token, Some("nonce-abc"), 1_700_000_100)
            .await
            .unwrap();
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unknown_kid_forces_one_refresh_then_is_throttled() {
        let (_, old_jwks) = test_material();
        let (rotated_key, new_jwks_raw) = test_material();
        let new_jwks = new_jwks_raw.replace(r#""kid":"test-key""#, r#""kid":"rotated-key""#);
        let old_response = http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            old_jwks.as_bytes(),
        );
        let new_response = http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            new_jwks.as_bytes(),
        );
        let (url, requests) = spawn_http_responses(vec![old_response, new_response]);
        let mut verifier = test_verifier();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();
        let initial = verifier.jwks_for_kid("test-key").await.unwrap();
        assert_eq!(initial, old_jwks.as_bytes());
        let rotated_token = signed_test_token(&rotated_key, "rotated-key", |_| {});
        verifier
            .verify(&rotated_token, Some("nonce-abc"), 1_700_000_100)
            .await
            .unwrap();
        let throttled = verifier.jwks_for_kid("another-unknown-key").await.unwrap();
        assert_eq!(throttled, new_jwks.as_bytes());
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_cold_cache_requests_share_one_fetch() {
        let (_, jwks) = test_material();
        let response = http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            jwks.as_bytes(),
        );
        let (url, requests) = spawn_http_responses(vec![response]);
        let mut verifier = test_verifier();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();
        let (a, b, c) = tokio::join!(
            verifier.jwks_for_kid("test-key"),
            verifier.jwks_for_kid("test-key"),
            verifier.jwks_for_kid("test-key")
        );
        assert!(a.is_ok() && b.is_ok() && c.is_ok());
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn expired_cache_fails_closed_when_refresh_fails() {
        let (_, jwks) = test_material();
        let good = http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            jwks.as_bytes(),
        );
        let unavailable = http_response("503 Service Unavailable", "Content-Length: 0\r\n", b"");
        let (url, requests) = spawn_http_responses(vec![good, unavailable]);
        let mut verifier = test_verifier();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();
        verifier.cache_ttl = Duration::from_millis(1);
        verifier.jwks_for_kid("test-key").await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(matches!(
            verifier.jwks_for_kid("test-key").await,
            Err(OidcVerificationError::JwksFetchFailed)
        ));
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_unknown_kid_rotation_requests_share_one_refresh() {
        let (_, old_jwks) = test_material();
        let (_, rotated_jwks_raw) = test_material();
        let rotated_jwks =
            rotated_jwks_raw.replace(r#""kid":"test-key""#, r#""kid":"rotated-key""#);
        let initial = http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            old_jwks.as_bytes(),
        );
        let rotated = http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            rotated_jwks.as_bytes(),
        );
        let (url, requests) = spawn_http_responses(vec![initial, rotated]);
        let mut verifier = test_verifier();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();

        verifier.jwks_for_kid("test-key").await.unwrap();
        let (a, b, c) = tokio::join!(
            verifier.jwks_for_kid("rotated-key"),
            verifier.jwks_for_kid("unknown-a"),
            verifier.jwks_for_kid("unknown-b")
        );
        assert!(a.is_ok() && b.is_ok() && c.is_ok());
        assert_eq!(a.unwrap(), rotated_jwks.as_bytes());
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_unknown_kid_requests_share_a_failed_refresh_attempt() {
        let (_, jwks) = test_material();
        let initial = http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            jwks.as_bytes(),
        );
        let unavailable = http_response("503 Service Unavailable", "Content-Length: 0\r\n", b"");
        let (url, requests) = spawn_http_responses(vec![initial, unavailable]);
        let mut verifier = test_verifier();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();

        verifier.jwks_for_kid("test-key").await.unwrap();
        let (a, b, c) = tokio::join!(
            verifier.jwks_for_kid("unknown-a"),
            verifier.jwks_for_kid("unknown-b"),
            verifier.jwks_for_kid("unknown-c")
        );
        let errors = [a, b, c].into_iter().filter(Result::is_err).count();
        assert_eq!(
            errors, 1,
            "only the request that performs refresh should see its failure"
        );
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failed_unknown_kid_refresh_is_throttled() {
        let (_, jwks) = test_material();
        let good = http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            jwks.as_bytes(),
        );
        let unavailable = http_response("503 Service Unavailable", "Content-Length: 0\r\n", b"");
        let (url, requests) = spawn_http_responses(vec![good, unavailable]);
        let mut verifier = test_verifier();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();

        verifier.jwks_for_kid("test-key").await.unwrap();
        assert!(matches!(
            verifier.jwks_for_kid("new-key-a").await,
            Err(OidcVerificationError::JwksFetchFailed)
        ));
        // A second unknown kid during the cooldown must not trigger another
        // network request; the old JWKS remains fresh but cannot authorize it.
        assert!(verifier.jwks_for_kid("new-key-b").await.is_ok());
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn rejects_non_success_jwks_http_status() {
        let url = spawn_http_response(http_response(
            "503 Service Unavailable",
            "Content-Length: 0\r\n",
            b"",
        ));
        // The production constructor requires HTTPS. Exercise the same client
        // request path through a test-only verifier with the local endpoint.
        let mut verifier = OidcJwksVerifier::new(policy(), "https://issuer.example/jwks").unwrap();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();
        let (key, _) = test_material();
        let token = signed_test_token(&key, "test-key", |_| {});
        assert!(matches!(
            verifier
                .verify(&token, Some("nonce-abc"), 1_700_000_100)
                .await,
            Err(OidcVerificationError::JwksFetchFailed)
        ));
    }

    #[tokio::test]
    async fn rejects_redirect_responses_without_following_them() {
        let url = spawn_http_response(http_response(
            "302 Found",
            "Location: http://127.0.0.1:1/redirect-target\r\nContent-Length: 0\r\n",
            b"",
        ));
        let mut verifier = OidcJwksVerifier::new(policy(), "https://issuer.example/jwks").unwrap();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();
        let (key, _) = test_material();
        let token = signed_test_token(&key, "test-key", |_| {});
        assert!(matches!(
            verifier
                .verify(&token, Some("nonce-abc"), 1_700_000_100)
                .await,
            Err(OidcVerificationError::JwksFetchFailed)
        ));
    }

    #[tokio::test]
    async fn rejects_oversized_jwks_body_without_content_length() {
        // Use valid HTTP/1.1 chunked framing so the client receives a
        // streaming body with no Content-Length header.
        let body = vec![b' '; MAX_JWKS_BYTES + 1];
        let mut chunked = Vec::new();
        for chunk in body.chunks(16 * 1024) {
            chunked.extend_from_slice(format!("{:X}\r\n", chunk.len()).as_bytes());
            chunked.extend_from_slice(chunk);
            chunked.extend_from_slice(b"\r\n");
        }
        chunked.extend_from_slice(b"0\r\n\r\n");
        let response = http_response("200 OK", "Transfer-Encoding: chunked\r\n", &chunked);
        let url = spawn_http_response(response);
        let mut verifier = OidcJwksVerifier::new(policy(), "https://issuer.example/jwks").unwrap();
        verifier.jwks_url = reqwest::Url::parse(&url).unwrap();
        let (key, _) = test_material();
        let token = signed_test_token(&key, "test-key", |_| {});
        let result = verifier
            .verify(&token, Some("nonce-abc"), 1_700_000_100)
            .await;
        assert!(
            matches!(result, Err(OidcVerificationError::InvalidJwks)),
            "unexpected oversized JWKS result: {result:?}"
        );
    }
}
