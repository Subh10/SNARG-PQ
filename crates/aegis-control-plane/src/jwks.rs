//! Bounded, HTTPS-only JWKS retrieval and rotation-aware caching.
//!
//! The endpoint is trusted deployment configuration. Do not derive it from
//! token claims, request parameters, or untrusted discovery metadata.

use std::{fmt, time::Duration};

use jsonwebtoken::jwk::JwkSet;
use tokio::{sync::Mutex, time::Instant};

use crate::oidc::{OidcVerificationError, OidcVerifier};
use crate::tenant_session::VerifiedOidcIdentity;

const MAX_JWKS_BYTES: usize = 1_048_576;

/// Fetches and caches issuer signing keys with a bounded lifetime.
pub struct JwksManager {
    endpoint: reqwest::Url,
    issuer: String,
    audience: String,
    cache_ttl: Duration,
    client: reqwest::Client,
    cache: Mutex<Option<CachedJwks>>,
}

struct CachedJwks {
    json: String,
    expires_at: Instant,
}

impl JwksManager {
    /// Creates a manager for an explicitly trusted HTTPS JWKS endpoint.
    pub fn new(
        endpoint: &str,
        issuer: impl Into<String>,
        audience: impl Into<String>,
        cache_ttl: Duration,
        request_timeout: Duration,
    ) -> Result<Self, JwksError> {
        let endpoint = reqwest::Url::parse(endpoint).map_err(|_| JwksError::InvalidEndpoint)?;
        let loopback_http_test_endpoint = cfg!(test)
            && endpoint.scheme() == "http"
            && endpoint
                .host_str()
                .is_some_and(|host| host == "127.0.0.1" || host == "localhost");
        if (endpoint.scheme() != "https" && !loopback_http_test_endpoint)
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
            || cache_ttl.is_zero()
            || request_timeout.is_zero()
            || request_timeout > Duration::from_secs(30)
        {
            return Err(JwksError::InvalidEndpoint);
        }
        let issuer = issuer.into();
        let audience = audience.into();
        if issuer.trim().is_empty() || audience.trim().is_empty() {
            return Err(JwksError::InvalidConfiguration);
        }
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(request_timeout)
            .build()
            .map_err(|_| JwksError::Transport)?;
        Ok(Self {
            endpoint,
            issuer,
            audience,
            cache_ttl,
            client,
            cache: Mutex::new(None),
        })
    }

    /// Verifies an ID token, refreshing once on an unknown key ID.
    pub async fn verify_id_token(
        &self,
        token: &str,
        expected_nonce: &str,
    ) -> Result<VerifiedOidcIdentity, JwksError> {
        let verifier = self.verifier(false).await?;
        match verifier.verify_id_token(token, expected_nonce) {
            Ok(identity) => Ok(identity),
            Err(OidcVerificationError::UnknownSigningKey) => self
                .verifier(true)
                .await?
                .verify_id_token(token, expected_nonce)
                .map_err(JwksError::Verification),
            Err(error) => Err(JwksError::Verification(error)),
        }
    }

    async fn verifier(&self, force_refresh: bool) -> Result<OidcVerifier, JwksError> {
        let mut cache = self.cache.lock().await;
        let fresh = cache
            .as_ref()
            .is_some_and(|entry| entry.expires_at > Instant::now());
        if force_refresh || !fresh {
            match self.fetch_jwks().await {
                Ok(json) => {
                    *cache = Some(CachedJwks {
                        json,
                        expires_at: Instant::now() + self.cache_ttl,
                    });
                }
                Err(error) => {
                    // Never use expired keys as a fallback after a failed refresh.
                    if !cache
                        .as_ref()
                        .is_some_and(|entry| entry.expires_at > Instant::now())
                    {
                        return Err(error);
                    }
                    // A still-valid snapshot remains usable for already-known keys.
                }
            }
        }
        let json = cache
            .as_ref()
            .filter(|entry| entry.expires_at > Instant::now())
            .map(|entry| entry.json.as_str())
            .ok_or(JwksError::Unavailable)?;
        OidcVerifier::new(self.issuer.clone(), self.audience.clone(), json)
            .map_err(JwksError::Verification)
    }

    async fn fetch_jwks(&self) -> Result<String, JwksError> {
        let response = self
            .client
            .get(self.endpoint.clone())
            .header(
                reqwest::header::ACCEPT,
                "application/jwk-set+json, application/json",
            )
            .send()
            .await
            .map_err(|_| JwksError::Transport)?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|length| length > MAX_JWKS_BYTES as u64)
        {
            return Err(JwksError::InvalidResponse);
        }
        let bytes = response.bytes().await.map_err(|_| JwksError::Transport)?;
        if bytes.is_empty() || bytes.len() > MAX_JWKS_BYTES {
            return Err(JwksError::InvalidResponse);
        }
        let set: JwkSet = serde_json::from_slice(&bytes).map_err(|_| JwksError::InvalidJwks)?;
        if set.keys.is_empty() {
            return Err(JwksError::InvalidJwks);
        }
        String::from_utf8(bytes.to_vec()).map_err(|_| JwksError::InvalidJwks)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwksError {
    InvalidEndpoint,
    InvalidConfiguration,
    Transport,
    InvalidResponse,
    InvalidJwks,
    Unavailable,
    Verification(OidcVerificationError),
}

impl fmt::Display for JwksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidEndpoint => "JWKS endpoint or cache/timeout configuration is invalid",
            Self::InvalidConfiguration => "OIDC issuer and audience must be non-empty",
            Self::Transport => "JWKS endpoint request failed",
            Self::InvalidResponse => "JWKS endpoint returned an unacceptable response",
            Self::InvalidJwks => "JWKS document is malformed or contains no keys",
            Self::Unavailable => "no unexpired JWKS snapshot is available",
            Self::Verification(_) => "OIDC ID-token verification failed",
        })
    }
}

impl std::error::Error for JwksError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_trusted_https_endpoint_and_bounded_timeouts() {
        for endpoint in [
            "http://issuer.example/keys",
            "https://user:pass@issuer.example/keys",
            "https://issuer.example/keys#fragment",
        ] {
            assert!(matches!(
                JwksManager::new(
                    endpoint,
                    "https://issuer.example",
                    "client",
                    Duration::from_secs(300),
                    Duration::from_secs(5)
                ),
                Err(JwksError::InvalidEndpoint)
            ));
        }
        assert!(matches!(
            JwksManager::new(
                "https://issuer.example/keys",
                "https://issuer.example",
                "client",
                Duration::ZERO,
                Duration::from_secs(5)
            ),
            Err(JwksError::InvalidEndpoint)
        ));
        assert!(matches!(
            JwksManager::new(
                "https://issuer.example/keys",
                "https://issuer.example",
                "client",
                Duration::from_secs(300),
                Duration::from_secs(31)
            ),
            Err(JwksError::InvalidEndpoint)
        ));
    }

    #[test]
    fn accepts_explicit_https_endpoint() {
        assert!(
            JwksManager::new(
                "https://issuer.example/.well-known/jwks.json",
                "https://issuer.example",
                "client",
                Duration::from_secs(300),
                Duration::from_secs(5)
            )
            .is_ok()
        );
    }

    fn mock_endpoint(responses: Vec<(u16, String)>) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0_u8; 2048];
                let _ = stream.read(&mut request);
                let reason = if status == 200 {
                    "OK"
                } else {
                    "Service Unavailable"
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });
        (format!("http://{address}/jwks"), worker)
    }

    fn manager_for_test(endpoint: &str, ttl: Duration) -> JwksManager {
        JwksManager::new(
            endpoint,
            "https://issuer.example",
            "client",
            ttl,
            Duration::from_secs(2),
        )
        .unwrap()
    }

    const OLD_KEYS: &str =
        r#"{ "keys": [{ "kty": "RSA", "kid": "old-key", "n": "AQAB", "e": "AQAB" }] }"#;
    const NEW_KEYS: &str =
        r#"{ "keys": [{ "kty": "RSA", "kid": "new-key", "n": "AQAB", "e": "AQAB" }] }"#;

    #[tokio::test]
    async fn refresh_replaces_cached_snapshot_after_success() {
        let (endpoint, worker) =
            mock_endpoint(vec![(200, OLD_KEYS.to_owned()), (200, NEW_KEYS.to_owned())]);
        let manager = manager_for_test(&endpoint, Duration::from_secs(30));
        manager.verifier(false).await.unwrap();
        manager.verifier(true).await.unwrap();
        let cache = manager.cache.lock().await;
        let snapshot = cache.as_ref().unwrap();
        assert!(snapshot.json.contains("new-key"));
        assert!(!snapshot.json.contains("old-key"));
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn failed_refresh_keeps_only_a_still_valid_snapshot() {
        let (endpoint, worker) =
            mock_endpoint(vec![(200, OLD_KEYS.to_owned()), (503, String::new())]);
        let manager = manager_for_test(&endpoint, Duration::from_secs(30));
        manager.verifier(false).await.unwrap();
        assert!(manager.verifier(true).await.is_ok());
        assert!(
            manager
                .cache
                .lock()
                .await
                .as_ref()
                .unwrap()
                .json
                .contains("old-key")
        );
        worker.join().unwrap();

        let (endpoint, worker) = mock_endpoint(vec![
            (200, OLD_KEYS.to_owned()),
            (503, String::new()),
        ]);
        let manager = manager_for_test(&endpoint, Duration::from_millis(1));
        manager.verifier(false).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(matches!(
            manager.verifier(true).await,
            Err(JwksError::Transport | JwksError::InvalidResponse)
        ));
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn rejects_malformed_and_oversized_jwks_responses() {
        let (endpoint, worker) = mock_endpoint(vec![(200, "not-json".to_owned())]);
        let manager = manager_for_test(&endpoint, Duration::from_secs(30));
        assert!(matches!(
            manager.fetch_jwks().await,
            Err(JwksError::InvalidJwks)
        ));
        worker.join().unwrap();

        let (endpoint, worker) = mock_endpoint(vec![(200, "x".repeat(MAX_JWKS_BYTES + 1))]);
        let manager = manager_for_test(&endpoint, Duration::from_secs(30));
        assert!(matches!(
            manager.fetch_jwks().await,
            Err(JwksError::InvalidResponse)
        ));
        worker.join().unwrap();
    }

}
