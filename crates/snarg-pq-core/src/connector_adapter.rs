//! Typed contracts for resolving approved connector payloads and adapting connectors.
//!
//! This module deliberately does not execute work. It defines a narrow boundary
//! for a future worker: resolve a bounded payload, bind it to an already
//! persisted dispatch intent, then pass it to an explicitly selected adapter.
//! Implementations must revalidate durable approval/revocation and the current
//! worker lease immediately before any external side effect.

use crate::connector_dispatch::ConnectorDispatchIntent;
use crate::security_orchestration::ConnectorKind;
use sha2::{Digest, Sha256};

/// Version of the connector payload and adapter contract.
pub const CONNECTOR_ADAPTER_CONTRACT_VERSION: &str = "1.0.0";
/// Maximum serialized connector request body accepted by this boundary.
pub const MAX_CONNECTOR_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum length for opaque connector response identifiers.
pub const MAX_CONNECTOR_RESPONSE_ID_LENGTH: usize = 200;

/// A reference to payload data stored outside the dispatch outbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorPayloadReference {
    tenant_id: String,
    execution_id: String,
    request_digest_hex: String,
}

impl ConnectorPayloadReference {
    pub fn new(
        tenant_id: impl Into<String>,
        execution_id: impl Into<String>,
        request_digest_hex: impl Into<String>,
    ) -> Result<Self, ConnectorContractError> {
        let tenant_id = tenant_id.into();
        let execution_id = execution_id.into();
        let request_digest_hex = request_digest_hex.into();
        validate_identifier(&tenant_id)?;
        validate_identifier(&execution_id)?;
        validate_digest(&request_digest_hex)?;
        Ok(Self {
            tenant_id,
            execution_id,
            request_digest_hex: request_digest_hex.to_ascii_lowercase(),
        })
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn execution_id(&self) -> &str {
        &self.execution_id
    }

    pub fn request_digest_hex(&self) -> &str {
        &self.request_digest_hex
    }
}

/// Bounded request bytes returned by an application-owned payload resolver.
///
/// The body is the canonical byte representation used when the dispatch intent
/// was created. Construction verifies its SHA-256 digest before the payload can
/// be bound to an intent or passed to an adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConnectorPayload {
    canonical_request_digest_hex: String,
    content_type: String,
    body: Vec<u8>,
}

impl ResolvedConnectorPayload {
    pub fn new(
        canonical_request_digest_hex: impl Into<String>,
        content_type: impl Into<String>,
        body: Vec<u8>,
    ) -> Result<Self, ConnectorContractError> {
        let canonical_request_digest_hex = canonical_request_digest_hex.into();
        let content_type = content_type.into();
        validate_digest(&canonical_request_digest_hex)?;
        if body.is_empty() || body.len() > MAX_CONNECTOR_PAYLOAD_BYTES {
            return Err(ConnectorContractError::PayloadSizeExceeded);
        }
        if content_type.trim().is_empty() || content_type.len() > 128 {
            return Err(ConnectorContractError::InvalidContentType);
        }
        let actual_digest = hex::encode(Sha256::digest(&body));
        if actual_digest != canonical_request_digest_hex.to_ascii_lowercase() {
            return Err(ConnectorContractError::PayloadDigestMismatch);
        }
        Ok(Self {
            canonical_request_digest_hex: canonical_request_digest_hex.to_ascii_lowercase(),
            content_type,
            body,
        })
    }

    pub fn canonical_request_digest_hex(&self) -> &str {
        &self.canonical_request_digest_hex
    }

    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// Application-owned resolver for payloads kept outside the outbox.
pub trait ConnectorPayloadResolver {
    type Error;

    fn resolve(
        &self,
        reference: &ConnectorPayloadReference,
    ) -> Result<ResolvedConnectorPayload, Self::Error>;
}

/// A payload bound to one exact tenant-scoped dispatch intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorExecutionRequest {
    tenant_id: String,
    execution_id: String,
    connector: ConnectorKind,
    idempotency_key: String,
    payload: ResolvedConnectorPayload,
}

impl ConnectorExecutionRequest {
    pub fn bind(
        intent: &ConnectorDispatchIntent,
        payload: ResolvedConnectorPayload,
    ) -> Result<Self, ConnectorContractError> {
        if payload.canonical_request_digest_hex() != intent.request_digest_hex() {
            return Err(ConnectorContractError::PayloadDigestMismatch);
        }
        Ok(Self {
            tenant_id: intent.tenant_id().to_owned(),
            execution_id: intent.execution_id().to_owned(),
            connector: intent.connector(),
            idempotency_key: intent.idempotency_key().to_owned(),
            payload,
        })
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn execution_id(&self) -> &str {
        &self.execution_id
    }

    pub fn connector(&self) -> ConnectorKind {
        self.connector
    }

    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    pub fn payload(&self) -> &ResolvedConnectorPayload {
        &self.payload
    }
}

/// Outcome reported by a connector adapter after its own downstream call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorExecutionReceipt {
    external_reference: String,
    outcome: ConnectorExecutionOutcome,
}

impl ConnectorExecutionReceipt {
    pub fn new(
        external_reference: impl Into<String>,
        outcome: ConnectorExecutionOutcome,
    ) -> Result<Self, ConnectorContractError> {
        let external_reference = external_reference.into();
        validate_identifier(&external_reference)?;
        Ok(Self {
            external_reference,
            outcome,
        })
    }

    pub fn external_reference(&self) -> &str {
        &self.external_reference
    }

    pub fn outcome(&self) -> ConnectorExecutionOutcome {
        self.outcome
    }
}

/// Normalized adapter result; an uncertain outcome must be reconciled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorExecutionOutcome {
    Succeeded,
    Accepted,
    OutcomeUnknown,
}

/// Typed failures for payload and adapter contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorContractError {
    InvalidIdentifier,
    InvalidDigest,
    InvalidContentType,
    PayloadSizeExceeded,
    PayloadDigestMismatch,
}

/// Application-provided adapter for exactly one declared connector kind.
///
/// Implementations must use downstream idempotency where supported, enforce
/// endpoint allowlists and TLS validation, apply bounded timeouts, redact logs,
/// and reconcile uncertain outcomes. They must not treat a worker lease as
/// exactly-once protection: a stale worker may already have started a request.
pub trait ConnectorAdapter {
    type Error;

    fn connector_kind(&self) -> ConnectorKind;

    fn execute(
        &self,
        request: &ConnectorExecutionRequest,
    ) -> Result<ConnectorExecutionReceipt, Self::Error>;
}

fn validate_identifier(value: &str) -> Result<(), ConnectorContractError> {
    if value.trim().is_empty() || value.len() > 200 {
        return Err(ConnectorContractError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_digest(value: &str) -> Result<(), ConnectorContractError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ConnectorContractError::InvalidDigest);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_reference_normalizes_digest_and_preserves_scope() {
        let reference =
            ConnectorPayloadReference::new("tenant-a", "execution-1", "AB".repeat(32)).unwrap();
        assert_eq!(reference.tenant_id(), "tenant-a");
        assert_eq!(reference.execution_id(), "execution-1");
        assert_eq!(reference.request_digest_hex(), &"ab".repeat(32));
    }

    #[test]
    fn payload_reference_rejects_invalid_scope_and_digest() {
        assert_eq!(
            ConnectorPayloadReference::new("", "execution-1", "ab".repeat(32)),
            Err(ConnectorContractError::InvalidIdentifier)
        );
        assert_eq!(
            ConnectorPayloadReference::new("tenant-a", "execution-1", "not-a-digest"),
            Err(ConnectorContractError::InvalidDigest)
        );
    }

    #[test]
    fn resolved_payload_enforces_body_and_content_type_bounds() {
        assert_eq!(
            ResolvedConnectorPayload::new(
                hex::encode(Sha256::digest([])),
                "application/json",
                Vec::new()
            ),
            Err(ConnectorContractError::PayloadSizeExceeded)
        );
        assert_eq!(
            ResolvedConnectorPayload::new(hex::encode(Sha256::digest([1])), "", vec![1]),
            Err(ConnectorContractError::InvalidContentType)
        );
        assert_eq!(
            ResolvedConnectorPayload::new(
                hex::encode(Sha256::digest(vec![0; MAX_CONNECTOR_PAYLOAD_BYTES + 1])),
                "application/json",
                vec![0; MAX_CONNECTOR_PAYLOAD_BYTES + 1]
            ),
            Err(ConnectorContractError::PayloadSizeExceeded)
        );
    }

    #[test]
    fn rejects_payload_whose_bytes_do_not_match_declared_digest() {
        let result = ResolvedConnectorPayload::new(
            hex::encode(Sha256::digest(b"approved body")),
            "application/json",
            b"tampered body".to_vec(),
        );
        assert_eq!(result, Err(ConnectorContractError::PayloadDigestMismatch));
    }

    #[test]
    fn receipt_rejects_empty_or_oversized_external_reference() {
        assert_eq!(
            ConnectorExecutionReceipt::new("", ConnectorExecutionOutcome::Succeeded),
            Err(ConnectorContractError::InvalidIdentifier)
        );
        assert_eq!(
            ConnectorExecutionReceipt::new("x".repeat(201), ConnectorExecutionOutcome::Accepted),
            Err(ConnectorContractError::InvalidIdentifier)
        );
    }
}
