//! Versioned, tenant-scoped contracts for normalized security events and evidence.
//!
//! These types define the ingestion boundary only. They do not persist records,
//! authenticate sources, prove supplied timestamps trustworthy, or establish
//! tenant authorization. Callers must derive tenant identity from a verified
//! TenantSession, not from untrusted event payloads.

use serde::{Deserialize, Serialize};
use std::fmt;

pub const SECURITY_EVENT_SCHEMA_VERSION: u16 = 1;
pub const EVIDENCE_SCHEMA_VERSION: u16 = 1;
const MAX_IDENTIFIER_BYTES: usize = 256;
const MAX_EVENT_TYPE_BYTES: usize = 128;
const MAX_SOURCE_BYTES: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySeverity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub schema_version: u16,
    pub tenant_id: String,
    pub event_id: String,
    pub source: String,
    pub source_event_id: String,
    pub event_type: String,
    pub severity: SecuritySeverity,
    pub observed_at_unix_ms: i64,
    pub ingested_at_unix_ms: i64,
    pub source_version: String,
    pub attributes: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub schema_version: u16,
    pub tenant_id: String,
    pub evidence_id: String,
    pub event_id: String,
    pub source: String,
    pub source_record_id: String,
    /// SHA-256 digest of canonical evidence bytes, lowercase hexadecimal.
    pub sha256: String,
    pub media_type: String,
    pub captured_at_unix_ms: i64,
    pub collector_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractError {
    UnsupportedSchemaVersion,
    InvalidIdentifier(&'static str),
    InvalidTimestamp(&'static str),
    PayloadTooLarge,
    InvalidAttributes,
    InvalidDigest,
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion => {
                f.write_str("unsupported security contract schema version")
            }
            Self::InvalidIdentifier(field) => write!(
                f,
                "{field} must be non-empty, bounded, and contain no control characters"
            ),
            Self::InvalidTimestamp(field) => write!(
                f,
                "{field} must be a positive Unix timestamp in milliseconds"
            ),
            Self::PayloadTooLarge => f.write_str("event attributes exceed the 1 MiB limit"),
            Self::InvalidAttributes => f.write_str("event attributes must be a JSON object"),
            Self::InvalidDigest => {
                f.write_str("evidence digest must be 64 lowercase hexadecimal characters")
            }
        }
    }
}

impl std::error::Error for ContractError {}

fn validate_identifier(value: &str, field: &'static str, max: usize) -> Result<(), ContractError> {
    if value.trim().is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(ContractError::InvalidIdentifier(field));
    }
    Ok(())
}

impl SecurityEvent {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != SECURITY_EVENT_SCHEMA_VERSION {
            return Err(ContractError::UnsupportedSchemaVersion);
        }
        validate_identifier(&self.tenant_id, "tenant_id", MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&self.event_id, "event_id", MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&self.source, "source", MAX_SOURCE_BYTES)?;
        validate_identifier(
            &self.source_event_id,
            "source_event_id",
            MAX_IDENTIFIER_BYTES,
        )?;
        validate_identifier(&self.event_type, "event_type", MAX_EVENT_TYPE_BYTES)?;
        validate_identifier(&self.source_version, "source_version", MAX_IDENTIFIER_BYTES)?;
        if self.observed_at_unix_ms <= 0 {
            return Err(ContractError::InvalidTimestamp("observed_at_unix_ms"));
        }
        if self.ingested_at_unix_ms <= 0 {
            return Err(ContractError::InvalidTimestamp("ingested_at_unix_ms"));
        }
        if !self.attributes.is_object() {
            return Err(ContractError::InvalidAttributes);
        }
        let payload = serde_json::to_vec(&self.attributes)
            .map_err(|_| ContractError::InvalidAttributes)?;
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(ContractError::PayloadTooLarge);
        }
        Ok(())
    }
}

impl EvidenceRecord {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != EVIDENCE_SCHEMA_VERSION {
            return Err(ContractError::UnsupportedSchemaVersion);
        }
        validate_identifier(&self.tenant_id, "tenant_id", MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&self.evidence_id, "evidence_id", MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&self.event_id, "event_id", MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&self.source, "source", MAX_SOURCE_BYTES)?;
        validate_identifier(
            &self.source_record_id,
            "source_record_id",
            MAX_IDENTIFIER_BYTES,
        )?;
        validate_identifier(&self.media_type, "media_type", 128)?;
        validate_identifier(
            &self.collector_version,
            "collector_version",
            MAX_IDENTIFIER_BYTES,
        )?;
        if self.captured_at_unix_ms <= 0 {
            return Err(ContractError::InvalidTimestamp("captured_at_unix_ms"));
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ContractError::InvalidDigest);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> SecurityEvent {
        SecurityEvent {
            schema_version: SECURITY_EVENT_SCHEMA_VERSION,
            tenant_id: "tenant-a".into(),
            event_id: "event-1".into(),
            source: "edr".into(),
            source_event_id: "source-1".into(),
            event_type: "process.execution".into(),
            severity: SecuritySeverity::High,
            observed_at_unix_ms: 1_800_000_000_000,
            ingested_at_unix_ms: 1_800_000_000_100,
            source_version: "collector-1.0".into(),
            attributes: serde_json::json!({"process": "example"}),
        }
    }

    fn evidence() -> EvidenceRecord {
        EvidenceRecord {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            tenant_id: "tenant-a".into(),
            evidence_id: "evidence-1".into(),
            event_id: "event-1".into(),
            source: "edr".into(),
            source_record_id: "record-1".into(),
            sha256: "a".repeat(64),
            media_type: "application/json".into(),
            captured_at_unix_ms: 1_800_000_000_000,
            collector_version: "collector-1.0".into(),
        }
    }

    #[test]
    fn accepts_valid_event_and_evidence_contracts() {
        assert!(event().validate().is_ok());
        assert!(evidence().validate().is_ok());
    }

    #[test]
    fn rejects_unsupported_event_schema_version() {
        let mut value = event();
        value.schema_version = 99;
        assert_eq!(
            value.validate(),
            Err(ContractError::UnsupportedSchemaVersion)
        );
    }

    #[test]
    fn rejects_empty_or_control_character_identifiers() {
        let mut value = event();
        value.source = "edr\nforged".into();
        assert_eq!(
            value.validate(),
            Err(ContractError::InvalidIdentifier("source"))
        );
    }

    #[test]
    fn rejects_non_positive_timestamps() {
        let mut value = event();
        value.observed_at_unix_ms = 0;
        assert_eq!(
            value.validate(),
            Err(ContractError::InvalidTimestamp("observed_at_unix_ms"))
        );
    }

    #[test]
    fn rejects_oversized_event_payload() {
        let mut value = event();
        value.attributes = serde_json::json!({"large": "x".repeat(MAX_PAYLOAD_BYTES)});
        assert_eq!(value.validate(), Err(ContractError::PayloadTooLarge));
    }

    #[test]
    fn rejects_non_object_event_attributes() {
        let mut value = event();
        value.attributes = serde_json::json!(["not", "an", "object"]);
        assert_eq!(value.validate(), Err(ContractError::InvalidAttributes));
    }

    #[test]
    fn rejects_invalid_evidence_digest() {
        let mut value = evidence();
        value.sha256 = "not-a-sha256".into();
        assert_eq!(value.validate(), Err(ContractError::InvalidDigest));
    }

    #[test]
    fn rejects_evidence_linked_to_blank_event_identifier() {
        let mut value = evidence();
        value.event_id = " ".into();
        assert_eq!(
            value.validate(),
            Err(ContractError::InvalidIdentifier("event_id"))
        );
    }

    #[test]
    fn serializes_severity_as_stable_snake_case() {
        assert_eq!(
            serde_json::to_string(&SecuritySeverity::Critical).unwrap(),
            "\"critical\""
        );
    }
}
