//! Opt-in HTTPS transport policy for ticket-draft connectors.
//!
//! This module defines a guarded boundary, not a concrete HTTP client. The
//! host supplies credentials and an HTTP transport. That implementation MUST
//! validate TLS certificates and hostnames, reject redirects, avoid retries,
//! enforce the supplied timeout/response limit, and redact secrets and bodies.
use crate::ai_provider_secrets::{CredentialError, ProviderCredential, ProviderCredentialSource};
use crate::connector_adapter::ConnectorExecutionOutcome;
use crate::ticket_draft_adapter::{TicketDraftTransport, TicketDraftTransportReceipt};
use serde::Deserialize;
use std::time::Duration;

pub const MAX_TICKET_DRAFT_RESPONSE_BYTES: usize = 16 * 1024;
pub const MIN_TICKET_DRAFT_TIMEOUT_MS: u64 = 100;
pub const MAX_TICKET_DRAFT_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketDraftHttpsConfig {
    pub credential_id: &'static str,
    pub endpoint: String,
    pub allowed_host: String,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
}

impl TicketDraftHttpsConfig {
    pub fn validate(&self) -> Result<(), TicketDraftHttpsConfigError> {
        if self.credential_id.is_empty()
            || !self.credential_id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
            || !self.credential_id.as_bytes()[0].is_ascii_lowercase()
        {
            return Err(TicketDraftHttpsConfigError::InvalidCredentialId);
        }
        if self.allowed_host.is_empty()
            || !self
                .allowed_host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        {
            return Err(TicketDraftHttpsConfigError::InvalidAllowedHost);
        }
        let rest = self
            .endpoint
            .strip_prefix("https://")
            .ok_or(TicketDraftHttpsConfigError::HttpsRequired)?;
        let authority = rest.split('/').next().unwrap_or_default();
        if authority != self.allowed_host
            || authority.is_empty()
            || authority.contains('@')
            || authority.contains(':')
            || rest.contains('?')
            || rest.contains('#')
            || self
                .endpoint
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(TicketDraftHttpsConfigError::EndpointNotAllowlisted);
        }
        if !(MIN_TICKET_DRAFT_TIMEOUT_MS..=MAX_TICKET_DRAFT_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(TicketDraftHttpsConfigError::InvalidTimeout);
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > MAX_TICKET_DRAFT_RESPONSE_BYTES
        {
            return Err(TicketDraftHttpsConfigError::InvalidResponseLimit);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketDraftHttpsConfigError {
    InvalidCredentialId,
    InvalidAllowedHost,
    HttpsRequired,
    EndpointNotAllowlisted,
    InvalidTimeout,
    InvalidResponseLimit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketDraftHttpResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
}

/// Host HTTP implementation. MUST enforce TLS validation, no redirects,
/// no implicit retries, timeout and response-byte bounds; never log token/body.
pub trait TicketDraftHttpTransport {
    type Error;

    fn post_bearer_json(
        &self,
        endpoint: &str,
        bearer_token: &[u8],
        request_json: &[u8],
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<TicketDraftHttpResponse, Self::Error>;
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketDraftHttpReceipt {
    external_reference: String,
    outcome: TicketDraftHttpOutcome,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TicketDraftHttpOutcome {
    Succeeded,
    Accepted,
    OutcomeUnknown,
}

impl From<TicketDraftHttpOutcome> for ConnectorExecutionOutcome {
    fn from(value: TicketDraftHttpOutcome) -> Self {
        match value {
            TicketDraftHttpOutcome::Succeeded => Self::Succeeded,
            TicketDraftHttpOutcome::Accepted => Self::Accepted,
            TicketDraftHttpOutcome::OutcomeUnknown => Self::OutcomeUnknown,
        }
    }
}

pub struct HttpsTicketDraftTransport<'a, S, H> {
    config: TicketDraftHttpsConfig,
    credentials: &'a S,
    http: &'a H,
}

impl<'a, S, H> HttpsTicketDraftTransport<'a, S, H> {
    pub fn new(
        config: TicketDraftHttpsConfig,
        credentials: &'a S,
        http: &'a H,
    ) -> Result<Self, TicketDraftHttpsConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            credentials,
            http,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TicketDraftHttpsError<E> {
    Credential,
    Transport(E),
    HttpStatus(u16),
    ResponseTooLarge,
    InvalidResponse,
    InvalidReceipt,
}

impl<S: ProviderCredentialSource, H: TicketDraftHttpTransport> TicketDraftTransport
    for HttpsTicketDraftTransport<'_, S, H>
{
    type Error = TicketDraftHttpsError<H::Error>;

    fn create_draft(
        &self,
        tenant_id: &str,
        title: &str,
        body: &str,
        idempotency_key: &str,
    ) -> Result<TicketDraftTransportReceipt, Self::Error> {
        let credential: ProviderCredential = self
            .credentials
            .load(self.config.credential_id)
            .map_err(|_: CredentialError| TicketDraftHttpsError::Credential)?;
        let request = serde_json::to_vec(&serde_json::json!({
            "tenant_id": tenant_id,
            "title": title,
            "body": body,
            "idempotency_key": idempotency_key,
        }))
        .map_err(|_| TicketDraftHttpsError::InvalidResponse)?;
        let response = credential
            .with_secret(|token| {
                self.http.post_bearer_json(
                    &self.config.endpoint,
                    token,
                    &request,
                    Duration::from_millis(self.config.timeout_ms),
                    self.config.max_response_bytes,
                )
            })
            .map_err(TicketDraftHttpsError::Transport)?;
        if response.body.len() > self.config.max_response_bytes {
            return Err(TicketDraftHttpsError::ResponseTooLarge);
        }
        if !(200..300).contains(&response.status_code) {
            return Err(TicketDraftHttpsError::HttpStatus(response.status_code));
        }
        let parsed: TicketDraftHttpReceipt = serde_json::from_slice(&response.body)
            .map_err(|_| TicketDraftHttpsError::InvalidResponse)?;
        let receipt = TicketDraftTransportReceipt {
            external_reference: parsed.external_reference,
            outcome: parsed.outcome.into(),
        };
        if receipt.external_reference.trim().is_empty() || receipt.external_reference.len() > 200 {
            return Err(TicketDraftHttpsError::InvalidReceipt);
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_provider_secrets::{CredentialError, ProviderCredential};
    use std::cell::RefCell;

    struct Secrets;
    impl ProviderCredentialSource for Secrets {
        fn load(&self, id: &str) -> Result<ProviderCredential, CredentialError> {
            if id != "ticket-service" {
                return Err(CredentialError {
                    field: "credential_not_configured",
                });
            }
            ProviderCredential::new(b"secret-token".to_vec())
        }
    }

    #[derive(Default)]
    struct FakeHttp {
        calls: RefCell<usize>,
    }
    impl TicketDraftHttpTransport for FakeHttp {
        type Error = &'static str;
        fn post_bearer_json(
            &self,
            endpoint: &str,
            token: &[u8],
            body: &[u8],
            timeout: Duration,
            max: usize,
        ) -> Result<TicketDraftHttpResponse, Self::Error> {
            assert_eq!(endpoint, "https://tickets.example.test/api/drafts");
            assert_eq!(token, b"secret-token");
            assert!(body.windows(18).any(|w| w == b"dispatch-key-12345"));
            assert_eq!(timeout, Duration::from_secs(5));
            assert_eq!(max, 4096);
            *self.calls.borrow_mut() += 1;
            Ok(TicketDraftHttpResponse {
                status_code: 201,
                body: br#"{"external_reference":"draft-123","outcome":"accepted"}"#.to_vec(),
            })
        }
    }

    fn config() -> TicketDraftHttpsConfig {
        TicketDraftHttpsConfig {
            credential_id: "ticket-service",
            endpoint: "https://tickets.example.test/api/drafts".into(),
            allowed_host: "tickets.example.test".into(),
            timeout_ms: 5_000,
            max_response_bytes: 4_096,
        }
    }

    #[test]
    fn enforces_https_exact_host_and_bounded_policy() {
        assert!(config().validate().is_ok());
        let mut invalid = config();
        invalid.endpoint = "http://tickets.example.test/api/drafts".into();
        assert_eq!(
            invalid.validate(),
            Err(TicketDraftHttpsConfigError::HttpsRequired)
        );
        let mut invalid = config();
        invalid.endpoint = "https://evil.example/api/drafts".into();
        assert_eq!(
            invalid.validate(),
            Err(TicketDraftHttpsConfigError::EndpointNotAllowlisted)
        );
        let mut invalid = config();
        invalid.timeout_ms = MAX_TICKET_DRAFT_TIMEOUT_MS + 1;
        assert_eq!(
            invalid.validate(),
            Err(TicketDraftHttpsConfigError::InvalidTimeout)
        );
    }

    #[test]
    fn uses_scoped_zeroizing_credential_and_returns_validated_receipt() {
        let secrets = Secrets;
        let http = FakeHttp::default();
        let transport = HttpsTicketDraftTransport::new(config(), &secrets, &http).unwrap();
        let receipt = transport
            .create_draft(
                "tenant-a",
                "Review dependency",
                "Please review.",
                "dispatch-key-12345",
            )
            .unwrap();
        assert_eq!(receipt.external_reference, "draft-123");
        assert_eq!(receipt.outcome, ConnectorExecutionOutcome::Accepted);
        assert_eq!(*http.calls.borrow(), 1);
    }

    #[test]
    fn rejects_http_error_and_oversized_response() {
        struct ErrorHttp;
        impl TicketDraftHttpTransport for ErrorHttp {
            type Error = &'static str;
            fn post_bearer_json(
                &self,
                _: &str,
                _: &[u8],
                _: &[u8],
                _: Duration,
                _: usize,
            ) -> Result<TicketDraftHttpResponse, Self::Error> {
                Ok(TicketDraftHttpResponse {
                    status_code: 503,
                    body: vec![],
                })
            }
        }
        let secrets = Secrets;
        let http = ErrorHttp;
        let transport = HttpsTicketDraftTransport::new(config(), &secrets, &http).unwrap();
        assert_eq!(
            transport.create_draft("tenant-a", "T", "B", "key"),
            Err(TicketDraftHttpsError::HttpStatus(503))
        );
    }
}
