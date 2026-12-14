//! Narrow ticket-draft connector adapter with an application-owned transport.
//!
//! This adapter validates a small JSON request and delegates to a transport
//! supplied by the host application. It does not implement HTTP, load secrets,
//! or enable workflow execution. The host transport must enforce endpoint
//! allowlists, TLS, timeouts, redacted logging and downstream idempotency.

use crate::connector_adapter::{
    ConnectorExecutionOutcome, ConnectorExecutionReceipt, ConnectorExecutionRequest,
};
use crate::security_orchestration::ConnectorKind;
use serde::Deserialize;

/// Maximum title length accepted by the ticket-draft adapter.
pub const MAX_TICKET_TITLE_BYTES: usize = 160;
/// Maximum body length accepted by the ticket-draft adapter.
pub const MAX_TICKET_BODY_BYTES: usize = 8 * 1024;

/// Strict, bounded input accepted from a resolved connector payload.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketDraftPayload {
    title: String,
    body: String,
}

/// Result returned by the host-owned ticketing transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketDraftTransportReceipt {
    pub external_reference: String,
    pub outcome: ConnectorExecutionOutcome,
}

/// Host-owned transport. Implementations must pass the idempotency key through
/// to the downstream service and must never log payloads or credentials.
pub trait TicketDraftTransport {
    type Error;

    fn create_draft(
        &self,
        tenant_id: &str,
        title: &str,
        body: &str,
        idempotency_key: &str,
    ) -> Result<TicketDraftTransportReceipt, Self::Error>;
}

/// Validated ticket-draft adapter. No network client is included.
pub struct TicketDraftConnectorAdapter<T> {
    transport: T,
}

impl<T> TicketDraftConnectorAdapter<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }
}

/// Adapter validation errors. Transport failures remain the transport's error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketDraftAdapterError {
    WrongConnector,
    UnsupportedContentType,
    InvalidJson,
    InvalidTitle,
    InvalidBody,
    InvalidReceipt,
}

impl<T: TicketDraftTransport> crate::connector_adapter::ConnectorAdapter
    for TicketDraftConnectorAdapter<T>
{
    type Error = TicketDraftExecutionError<T::Error>;

    fn connector_kind(&self) -> ConnectorKind {
        ConnectorKind::TicketDraft
    }

    fn execute(
        &self,
        request: &ConnectorExecutionRequest,
    ) -> Result<ConnectorExecutionReceipt, Self::Error> {
        if request.connector() != ConnectorKind::TicketDraft {
            return Err(TicketDraftExecutionError::Validation(
                TicketDraftAdapterError::WrongConnector,
            ));
        }

        let content_type = request
            .payload()
            .content_type()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        if !content_type.eq_ignore_ascii_case("application/json") {
            return Err(TicketDraftExecutionError::Validation(
                TicketDraftAdapterError::UnsupportedContentType,
            ));
        }

        let payload: TicketDraftPayload = serde_json::from_slice(request.payload().body())
            .map_err(|_| {
                TicketDraftExecutionError::Validation(TicketDraftAdapterError::InvalidJson)
            })?;
        if payload.title.trim().is_empty()
            || payload.title.len() > MAX_TICKET_TITLE_BYTES
            || payload.title.contains('\n')
            || payload.title.contains('\r')
        {
            return Err(TicketDraftExecutionError::Validation(
                TicketDraftAdapterError::InvalidTitle,
            ));
        }
        if payload.body.trim().is_empty() || payload.body.len() > MAX_TICKET_BODY_BYTES {
            return Err(TicketDraftExecutionError::Validation(
                TicketDraftAdapterError::InvalidBody,
            ));
        }

        let result = self
            .transport
            .create_draft(
                request.tenant_id(),
                &payload.title,
                &payload.body,
                request.idempotency_key(),
            )
            .map_err(TicketDraftExecutionError::Transport)?;

        ConnectorExecutionReceipt::new(result.external_reference, result.outcome).map_err(|_| {
            TicketDraftExecutionError::Validation(TicketDraftAdapterError::InvalidReceipt)
        })
    }
}

/// Separates local validation failures from host transport failures.
#[derive(Debug, PartialEq, Eq)]
pub enum TicketDraftExecutionError<E> {
    Validation(TicketDraftAdapterError),
    Transport(E),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connector_adapter::{ConnectorAdapter, ResolvedConnectorPayload};
    use crate::connector_dispatch::ConnectorDispatchIntent;
    use crate::security_orchestration::ConnectorKind;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FakeTicketTransport {
        calls: RefCell<Vec<(String, String, String, String)>>,
    }

    impl TicketDraftTransport for FakeTicketTransport {
        type Error = &'static str;

        fn create_draft(
            &self,
            tenant_id: &str,
            title: &str,
            body: &str,
            idempotency_key: &str,
        ) -> Result<TicketDraftTransportReceipt, Self::Error> {
            self.calls.borrow_mut().push((
                tenant_id.to_owned(),
                title.to_owned(),
                body.to_owned(),
                idempotency_key.to_owned(),
            ));
            Ok(TicketDraftTransportReceipt {
                external_reference: "ticket-draft-42".into(),
                outcome: ConnectorExecutionOutcome::Accepted,
            })
        }
    }

    // The production intent constructor is approval-bound. This unit test
    // creates a request through a tiny test-only fixture in the parent module
    // so adapter behavior can be tested without a database or live connector.
    fn request(
        connector: ConnectorKind,
        content_type: &str,
        body: Vec<u8>,
    ) -> ConnectorExecutionRequest {
        let intent = ConnectorDispatchIntent::test_fixture(
            "tenant-test",
            "execution-test",
            connector,
            "dispatch-key-test",
            &"ab".repeat(32),
        );
        let payload = ResolvedConnectorPayload::new(&"ab".repeat(32), content_type, body).unwrap();
        ConnectorExecutionRequest::bind(&intent, payload).unwrap()
    }

    #[test]
    fn validates_and_dispatches_ticket_draft_with_downstream_idempotency() {
        let transport = FakeTicketTransport::default();
        let adapter = TicketDraftConnectorAdapter::new(transport);
        let request = request(
            ConnectorKind::TicketDraft,
            "application/json",
            br#"{"title":"Review PQC dependency","body":"Please verify the observed dependency."}"#
                .to_vec(),
        );

        let receipt = adapter.execute(&request).unwrap();
        assert_eq!(adapter.connector_kind(), ConnectorKind::TicketDraft);
        assert_eq!(receipt.external_reference(), "ticket-draft-42");
        assert_eq!(receipt.outcome(), ConnectorExecutionOutcome::Accepted);
        assert_eq!(
            adapter.transport().calls.borrow().as_slice(),
            &[(
                "tenant-test".into(),
                "Review PQC dependency".into(),
                "Please verify the observed dependency.".into(),
                "dispatch-key-test".into(),
            )]
        );
    }

    #[test]
    fn rejects_wrong_connector_before_transport() {
        let adapter = TicketDraftConnectorAdapter::new(FakeTicketTransport::default());
        let request = request(
            ConnectorKind::AdvisoryLookup,
            "application/json",
            br#"{"title":"Title","body":"Body"}"#.to_vec(),
        );
        assert_eq!(
            adapter.execute(&request),
            Err(TicketDraftExecutionError::Validation(
                TicketDraftAdapterError::WrongConnector
            ))
        );
        assert!(adapter.transport().calls.borrow().is_empty());
    }

    #[test]
    fn rejects_unknown_fields_invalid_json_and_non_json_content_type() {
        let adapter = TicketDraftConnectorAdapter::new(FakeTicketTransport::default());
        for (content_type, body, expected) in [
            (
                "text/plain",
                br#"{"title":"T","body":"B"}"#.to_vec(),
                TicketDraftAdapterError::UnsupportedContentType,
            ),
            (
                "application/json",
                br#"{"title":"T","body":"B","priority":"critical"}"#.to_vec(),
                TicketDraftAdapterError::InvalidJson,
            ),
            (
                "application/json",
                b"not-json".to_vec(),
                TicketDraftAdapterError::InvalidJson,
            ),
        ] {
            let request = request(ConnectorKind::TicketDraft, content_type, body);
            assert_eq!(
                adapter.execute(&request),
                Err(TicketDraftExecutionError::Validation(expected))
            );
        }
        assert!(adapter.transport().calls.borrow().is_empty());
    }

    #[test]
    fn rejects_empty_and_oversized_ticket_fields() {
        let adapter = TicketDraftConnectorAdapter::new(FakeTicketTransport::default());
        let cases = [
            (
                format!(
                    r#"{{"title":"{}","body":"Body"}}"#,
                    "x".repeat(MAX_TICKET_TITLE_BYTES + 1)
                ),
                TicketDraftAdapterError::InvalidTitle,
            ),
            (
                format!(
                    r#"{{"title":"Title","body":"{}"}}"#,
                    "x".repeat(MAX_TICKET_BODY_BYTES + 1)
                ),
                TicketDraftAdapterError::InvalidBody,
            ),
            (
                r#"{"title":" ","body":"Body"}"#.to_owned(),
                TicketDraftAdapterError::InvalidTitle,
            ),
            (
                r#"{"title":"Title","body":" "}"#.to_owned(),
                TicketDraftAdapterError::InvalidBody,
            ),
        ];
        for (body, expected) in cases {
            let request = request(
                ConnectorKind::TicketDraft,
                "application/json",
                body.into_bytes(),
            );
            assert_eq!(
                adapter.execute(&request),
                Err(TicketDraftExecutionError::Validation(expected))
            );
        }
        assert!(adapter.transport().calls.borrow().is_empty());
    }
}
