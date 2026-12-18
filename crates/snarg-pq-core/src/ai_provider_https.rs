//! HTTPS-only adapter boundary for opt-in AI review providers.
//!
//! Supplies endpoint validation, scoped credential lookup, and bounded
//! orchestration. The application supplies the HTTPS transport and MUST
//! validate certificates and hostnames, reject redirects, avoid retries,
//! enforce timeouts, and never log credentials or request contents.
use crate::ai_provider::{AiReviewProvider, ProviderTransportError};
use crate::ai_provider_secrets::ProviderCredentialSource;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsProviderConfig {
    pub provider_id: &'static str,
    pub endpoint: String,
    pub allowed_host: String,
}

impl HttpsProviderConfig {
    pub fn validate(&self) -> Result<(), HttpsAdapterError> {
        if self.provider_id.is_empty()
            || !self.provider_id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
            || !self.provider_id.as_bytes()[0].is_ascii_lowercase()
        {
            return Err(HttpsAdapterError::InvalidProviderId);
        }
        if self.allowed_host.is_empty()
            || !self
                .allowed_host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        {
            return Err(HttpsAdapterError::InvalidAllowedHost);
        }
        let rest = self
            .endpoint
            .strip_prefix("https://")
            .ok_or(HttpsAdapterError::HttpsRequired)?;
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.is_empty()
            || authority.contains('@')
            || authority.contains(':')
            || authority.contains('?')
            || authority.contains('#')
            || authority != self.allowed_host
            || rest.contains('#')
            || rest.contains('?')
            || self
                .endpoint
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(HttpsAdapterError::EndpointNotAllowlisted);
        }
        Ok(())
    }
}

/// Implementations MUST enforce TLS certificate/hostname validation, reject
/// redirects, avoid retries, honor timeout, and never log the borrowed token.
pub trait HttpsJsonTransport {
    fn post_bearer_json(
        &self,
        endpoint: &str,
        bearer_token: &[u8],
        request_json: &[u8],
        max_response_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, ProviderTransportError>;
}

pub struct HttpsAiReviewProvider<'a, S, T> {
    config: HttpsProviderConfig,
    secrets: &'a S,
    transport: &'a T,
}

impl<'a, S, T> HttpsAiReviewProvider<'a, S, T> {
    pub fn new(
        config: HttpsProviderConfig,
        secrets: &'a S,
        transport: &'a T,
    ) -> Result<Self, HttpsAdapterError> {
        config.validate()?;
        Ok(Self {
            config,
            secrets,
            transport,
        })
    }
}

impl<S: ProviderCredentialSource, T: HttpsJsonTransport> AiReviewProvider
    for HttpsAiReviewProvider<'_, S, T>
{
    fn provider_id(&self) -> &'static str {
        self.config.provider_id
    }

    fn complete(
        &self,
        request_json: &[u8],
        max_response_bytes: usize,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, ProviderTransportError> {
        let credential = self
            .secrets
            .load(self.config.provider_id)
            .map_err(|_| ProviderTransportError)?;
        credential.with_secret(|token| {
            self.transport.post_bearer_json(
                &self.config.endpoint,
                token,
                request_json,
                max_response_bytes,
                Duration::from_millis(timeout_ms),
            )
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpsAdapterError {
    InvalidProviderId,
    InvalidAllowedHost,
    HttpsRequired,
    EndpointNotAllowlisted,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_provider_secrets::{CredentialError, ProviderCredential};

    struct TestSecrets;
    impl ProviderCredentialSource for TestSecrets {
        fn load(&self, provider_id: &str) -> Result<ProviderCredential, CredentialError> {
            if provider_id != "test-provider" {
                return Err(CredentialError {
                    field: "provider_not_configured",
                });
            }
            ProviderCredential::new(b"test-token".to_vec())
        }
    }

    struct TestTransport;
    impl HttpsJsonTransport for TestTransport {
        fn post_bearer_json(
            &self,
            endpoint: &str,
            token: &[u8],
            body: &[u8],
            max: usize,
            timeout: Duration,
        ) -> Result<Vec<u8>, ProviderTransportError> {
            assert_eq!(endpoint, "https://api.example.test/v1/review");
            assert_eq!(token, b"test-token");
            assert_eq!(body, b"{}");
            assert_eq!(max, 128);
            assert_eq!(timeout, Duration::from_secs(5));
            Ok(br#"{"ok":true}"#.to_vec())
        }
    }

    fn config(endpoint: &str) -> HttpsProviderConfig {
        HttpsProviderConfig {
            provider_id: "test-provider",
            endpoint: endpoint.into(),
            allowed_host: "api.example.test".into(),
        }
    }

    #[test]
    fn accepts_exact_allowlisted_https_endpoint() {
        assert!(
            config("https://api.example.test/v1/review")
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn rejects_http_and_untrusted_authorities() {
        assert_eq!(
            config("http://api.example.test/v1").validate(),
            Err(HttpsAdapterError::HttpsRequired)
        );
        assert_eq!(
            config("https://evil.example/v1").validate(),
            Err(HttpsAdapterError::EndpointNotAllowlisted)
        );
        assert_eq!(
            config("https://api.example.test@evil.example/v1").validate(),
            Err(HttpsAdapterError::EndpointNotAllowlisted)
        );
    }

    #[test]
    fn rejects_query_fragment_port_and_whitespace() {
        for endpoint in [
            "https://api.example.test:8443/v1",
            "https://api.example.test/v1?redirect=https://evil.example",
            "https://api.example.test/v1#fragment",
            "https://api.example.test/v1 path",
        ] {
            assert!(config(endpoint).validate().is_err());
        }
    }

    #[test]
    fn adapter_scopes_secret_and_passes_limits_and_timeout() {
        let secrets = TestSecrets;
        let transport = TestTransport;
        let provider = HttpsAiReviewProvider::new(
            config("https://api.example.test/v1/review"),
            &secrets,
            &transport,
        )
        .unwrap();
        assert_eq!(
            provider.complete(b"{}", 128, 5_000).unwrap(),
            br#"{"ok":true}"#
        );
    }
}
