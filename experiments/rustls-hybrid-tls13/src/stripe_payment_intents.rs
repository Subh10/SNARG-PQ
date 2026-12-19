//! Stripe PaymentIntent adapter boundary (test mode only).
//!
 //! This module constructs narrowly scoped Stripe API v1 requests. It does not
//! perform automatic retries, persist idempotency keys, or authorize actions.
//! The caller must persist the exact key and semantic request before dispatch.
use std::fmt;

use serde::Deserialize;

const STRIPE_API: &str = "https://api.stripe.com";

#[derive(Clone)]
pub struct StripeTestSecret(String);

impl StripeTestSecret {
    pub fn new(value: impl Into<String>) -> Result<Self, StripeAdapterError> {
        let value = value.into();
        if !value.starts_with("sk_test_") || value.len() <= "sk_test_".len() {
            return Err(StripeAdapterError::TestModeCredentialRequired);
        }
        if value.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
            return Err(StripeAdapterError::InvalidCredential);
        }
        Ok(Self(value))
    }

    fn authorization_header(&self) -> String {
        format!("Bearer {}", self.0)
    }
}

impl fmt::Debug for StripeTestSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("StripeTestSecret").field(&"[REDACTED]").finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeHttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeHttpResponse {
    pub status: u16,
    pub body: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StripeTransportError {
    Timeout,
    Connection,
    Other(String),
}

/// Implement this boundary with a production HTTP client only after transport
/// TLS, timeout, redirect, proxy, and secret-redaction policy has been reviewed.
pub trait StripeTransport: Send + Sync {
    async fn send(
        &self,
        request: StripeHttpRequest,
    ) -> Result<StripeHttpResponse, StripeTransportError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatePaymentIntent {
    pub amount_minor: i64,
    pub currency: String,
    /// Stable, opaque key generated and durably persisted by the caller.
    pub provider_idempotency_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentIntentSnapshot {
    pub id: String,
    pub amount_minor: i64,
    pub currency: String,
    pub status: String,
    pub live_mode: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StripeAdapterError {
    TestModeCredentialRequired,
    InvalidCredential,
    InvalidApiVersion,
    InvalidAmount,
    InvalidCurrency,
    InvalidIdempotencyKey,
    InvalidPaymentIntentId,
    Transport(StripeTransportError),
    HttpStatus(u16),
    InvalidResponse,
    UnexpectedLiveModeResponse,
}

#[derive(Deserialize)]
struct PaymentIntentResponse {
    id: String,
    object: String,
    amount: i64,
    currency: String,
    status: String,
    livemode: bool,
}

pub struct StripeTestAdapter<T> {
    transport: T,
    secret: StripeTestSecret,
    api_version: Option<String>,
}

impl<T: StripeTransport> StripeTestAdapter<T> {
    pub fn new(transport: T, secret: StripeTestSecret) -> Self {
        Self {
            transport,
            secret,
            api_version: None,
        }
    }

    /// Pin the Stripe API version explicitly; arbitrary header injection is not
    /// exposed. Version must be a non-empty printable token.
    pub fn with_api_version(
        mut self,
        version: impl Into<String>,
    ) -> Result<Self, StripeAdapterError> {
        let version = version.into();
        if version.is_empty()
            || !version.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(StripeAdapterError::InvalidApiVersion);
        }
        self.api_version = Some(version);
        Ok(self)
    }

    /// Creates a PaymentIntent using the caller's persisted original key.
    /// No retries are performed here, including after transport errors.
    pub async fn create_payment_intent(
        &self,
        input: &CreatePaymentIntent,
    ) -> Result<PaymentIntentSnapshot, StripeAdapterError> {
        validate_create(input)?;
        let body = format!(
            "amount={}&currency={}&automatic_payment_methods%5Benabled%5D=true",
            input.amount_minor,
            input.currency
        );
        let request = self.request(
            "POST",
            format!("{STRIPE_API}/v1/payment_intents"),
            vec![("Idempotency-Key".to_owned(), input.provider_idempotency_key.clone())],
            body,
        );
        self.send_and_parse(request).await
    }

    /// Retrieves only a previously persisted PaymentIntent identifier.
    pub async fn retrieve_payment_intent(
        &self,
        payment_intent_id: &str,
    ) -> Result<PaymentIntentSnapshot, StripeAdapterError> {
        if !valid_provider_id(payment_intent_id, "pi_") {
            return Err(StripeAdapterError::InvalidPaymentIntentId);
        }
        let request = self.request(
            "GET",
            format!("{STRIPE_API}/v1/payment_intents/{payment_intent_id}"),
            Vec::new(),
            String::new(),
        );
        self.send_and_parse(request).await
    }

    fn request(
        &self,
        method: &'static str,
        url: String,
        extra_headers: Vec<(String, String)>,
        body: String,
    ) -> StripeHttpRequest {
        let mut headers = vec![
            ("Authorization".to_owned(), self.secret.authorization_header()),
            ("Accept".to_owned(), "application/json".to_owned()),
        ];
        if let Some(version) = &self.api_version {
            headers.push(("Stripe-Version".to_owned(), version.clone()));
        }
        if method == "POST" {
            headers.push((
                "Content-Type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            ));
        }
        headers.extend(extra_headers);
        StripeHttpRequest { method, url, headers, body }
    }

    async fn send_and_parse(
        &self,
        request: StripeHttpRequest,
    ) -> Result<PaymentIntentSnapshot, StripeAdapterError> {
        let response = self.transport.send(request).await
            .map_err(StripeAdapterError::Transport)?;
        if !(200..300).contains(&response.status) {
            return Err(StripeAdapterError::HttpStatus(response.status));
        }
        let parsed: PaymentIntentResponse = serde_json::from_str(&response.body)
            .map_err(|_| StripeAdapterError::InvalidResponse)?;
        if parsed.object != "payment_intent"
            || !valid_provider_id(&parsed.id, "pi_")
            || parsed.amount < 0
            || !valid_currency(&parsed.currency)
            || parsed.status.is_empty()
        {
            return Err(StripeAdapterError::InvalidResponse);
        }
        if parsed.livemode {
            return Err(StripeAdapterError::UnexpectedLiveModeResponse);
        }
        Ok(PaymentIntentSnapshot {
            id: parsed.id,
            amount_minor: parsed.amount,
            currency: parsed.currency,
            status: parsed.status,
            live_mode: parsed.livemode,
        })
    }
}

fn validate_create(input: &CreatePaymentIntent) -> Result<(), StripeAdapterError> {
    if input.amount_minor <= 0 {
        return Err(StripeAdapterError::InvalidAmount);
    }
    if !valid_currency(&input.currency) {
        return Err(StripeAdapterError::InvalidCurrency);
    }
    let key = input.provider_idempotency_key.as_bytes();
    if key.len() < 16
        || key.len() > 255
        || !key.iter().all(|b| b.is_ascii_graphic())
    {
        return Err(StripeAdapterError::InvalidIdempotencyKey);
    }
    Ok(())
}

fn valid_currency(value: &str) -> bool {
    value.len() == 3 && value.bytes().all(|b| b.is_ascii_lowercase())
}

fn valid_provider_id(value: &str, prefix: &str) -> bool {
    value.starts_with(prefix)
        && value.len() > prefix.len()
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct MockTransport {
        requests: Arc<Mutex<Vec<StripeHttpRequest>>>,
        response: StripeHttpResponse,
    }

    impl StripeTransport for MockTransport {
        async fn send(
            &self,
            request: StripeHttpRequest,
        ) -> Result<StripeHttpResponse, StripeTransportError> {
            self.requests.lock().unwrap().push(request);
            Ok(self.response.clone())
        }
    }

    fn fixture() -> StripeHttpResponse {
        StripeHttpResponse {
            status: 200,
            body: r#"{"id":"pi_test123","object":"payment_intent","amount":1200,"currency":"usd","status":"requires_payment_method","livemode":false}"#.to_owned(),
        }
    }

    fn adapter(response: StripeHttpResponse) -> (StripeTestAdapter<MockTransport>, Arc<Mutex<Vec<StripeHttpRequest>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            requests: Arc::clone(&requests),
            response,
        };
        let secret = StripeTestSecret::new("sk_test_unit_test_secret").unwrap();
        (StripeTestAdapter::new(transport, secret), requests)
    }

    #[test]
    fn rejects_live_credentials_and_redacts_test_secret_debug() {
        assert!(matches!(
            StripeTestSecret::new("sk_live_never_allowed"),
            Err(StripeAdapterError::TestModeCredentialRequired)
        ));
        let secret = StripeTestSecret::new("sk_test_do_not_print").unwrap();
        assert!(!format!("{secret:?}").contains("do_not_print"));
    }

    #[tokio::test]
    async fn create_uses_exact_caller_key_and_test_mode_endpoint() {
        let (adapter, requests) = adapter(fixture());
        let result = adapter.create_payment_intent(&CreatePaymentIntent {
            amount_minor: 1200,
            currency: "usd".to_owned(),
            provider_idempotency_key: "opaque-random-key-123456".to_owned(),
        }).await.unwrap();
        assert_eq!(result.id, "pi_test123");
        let sent = requests.lock().unwrap();
        assert_eq!(sent.len(), 1, "adapter must not retry automatically");
        assert_eq!(sent[0].method, "POST");
        assert_eq!(sent[0].url, "https://api.stripe.com/v1/payment_intents");
        assert!(sent[0].headers.iter().any(|(k, v)| k == "Idempotency-Key" && v == "opaque-random-key-123456"));
        assert!(sent[0].body.contains("amount=1200"));
        assert!(sent[0].body.contains("currency=usd"));
    }

    #[tokio::test]
    async fn retrieve_uses_known_payment_intent_id_and_never_sends_idempotency_key() {
        let (adapter, requests) = adapter(fixture());
        adapter.retrieve_payment_intent("pi_test123").await.unwrap();
        let sent = requests.lock().unwrap();
        assert_eq!(sent[0].method, "GET");
        assert!(sent[0].url.ends_with("/v1/payment_intents/pi_test123"));
        assert!(!sent[0].headers.iter().any(|(k, _)| k == "Idempotency-Key"));
    }

    #[tokio::test]
    async fn refuses_live_mode_provider_response() {
        let mut response = fixture();
        response.body = response.body.replace("\"livemode\":false", "\"livemode\":true");
        let (adapter, _) = adapter(response);
        assert_eq!(
            adapter.retrieve_payment_intent("pi_test123").await,
            Err(StripeAdapterError::UnexpectedLiveModeResponse)
        );
    }

    #[tokio::test]
    async fn rejects_invalid_request_before_transport() {
        let (adapter, requests) = adapter(fixture());
        let result = adapter.create_payment_intent(&CreatePaymentIntent {
            amount_minor: 0,
            currency: "usd".to_owned(),
            provider_idempotency_key: "opaque-random-key-123456".to_owned(),
        }).await;
        assert_eq!(result, Err(StripeAdapterError::InvalidAmount));
        assert!(requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rejects_provider_error_without_retry() {
        let (adapter, requests) = adapter(StripeHttpResponse {
            status: 500,
            body: "{}".to_owned(),
        });
        assert_eq!(
            adapter.create_payment_intent(&CreatePaymentIntent {
                amount_minor: 1200,
                currency: "usd".to_owned(),
                provider_idempotency_key: "opaque-random-key-123456".to_owned(),
            }).await,
            Err(StripeAdapterError::HttpStatus(500))
        );
        assert_eq!(requests.lock().unwrap().len(), 1);
    }
}
