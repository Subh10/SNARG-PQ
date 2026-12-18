//! Tenant-bound batch ingestion and source connector contracts.
//!
//! This module is an application-layer ingestion boundary, not an HTTP server.
//! Connector implementations must authenticate their source independently,
//! normalize untrusted records, and never choose the tenant authorization
//! context. Tenant identity is enforced by the verified TenantSession.

use std::{collections::HashSet, fmt};

use serde::{Deserialize, Serialize};
use sqlx::Acquire;

use crate::{
    security_event::{EvidenceRecord, SecurityEvent},
    security_event_store::{
        SecurityStoreError, insert_evidence_record_in_transaction,
        insert_security_event_in_transaction,
    },
    tenant_session::TenantSession,
};

pub const MAX_EVENTS_PER_BATCH: usize = 100;
pub const MAX_EVIDENCE_PER_BATCH: usize = 200;
pub const MAX_CONNECTOR_ID_BYTES: usize = 128;
pub const MAX_RAW_RECORD_BYTES: usize = 1_048_576;
pub const MAX_BATCH_PAYLOAD_BYTES: usize = 8 * 1_048_576;

/// Stable, operator-configured identity for a source integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorDescriptor {
    pub connector_id: String,
    pub display_name: String,
    pub version: String,
}

impl ConnectorDescriptor {
    pub fn validate(&self) -> Result<(), IngestionError> {
        validate_label(&self.connector_id, MAX_CONNECTOR_ID_BYTES)?;
        validate_label(&self.display_name, 256)?;
        validate_label(&self.version, 128)
    }
}

/// Untrusted record delivered by a connector after its transport adapter has
/// decoded the source payload. The original payload remains opaque JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawSecurityRecord {
    pub source_record_id: String,
    pub observed_at_unix_ms: i64,
    pub payload: serde_json::Value,
}

impl RawSecurityRecord {
    pub fn validate(&self) -> Result<(), IngestionError> {
        validate_label(&self.source_record_id, 256)?;
        if self.observed_at_unix_ms <= 0 {
            return Err(IngestionError::InvalidRecord);
        }
        let encoded =
            serde_json::to_vec(&self.payload).map_err(|_| IngestionError::InvalidRecord)?;
        if encoded.len() > MAX_RAW_RECORD_BYTES {
            return Err(IngestionError::RecordTooLarge);
        }
        Ok(())
    }
}

/// A connector converts source-specific records into the versioned common
/// event/evidence contracts. Implementations must not infer tenant authority.
pub trait SecurityEventConnector: Send + Sync {
    fn descriptor(&self) -> &ConnectorDescriptor;

    fn normalize(
        &self,
        record: RawSecurityRecord,
        tenant_id: &str,
        ingested_at_unix_ms: i64,
    ) -> Result<NormalizedSecurityRecord, IngestionError>;
}

#[derive(Debug, Clone, PartialEq)]
pub struct NormalizedSecurityRecord {
    pub event: SecurityEvent,
    pub evidence: Vec<EvidenceRecord>,
}

/// Validate untrusted connector input and enforce tenant/source provenance
/// on the connector's normalized output before it can enter an ingestion batch.
pub fn normalize_record(
    connector: &dyn SecurityEventConnector,
    record: RawSecurityRecord,
    tenant_id: &str,
    ingested_at_unix_ms: i64,
) -> Result<NormalizedSecurityRecord, IngestionError> {
    connector.descriptor().validate()?;
    record.validate()?;
    validate_label(tenant_id, 256)?;
    if ingested_at_unix_ms <= 0 {
        return Err(IngestionError::InvalidRecord);
    }

    // Preserve source-owned metadata before handing the record to an
    // implementation: normalized output must remain linked to the exact
    // decoded source record, not merely to the configured connector.
    let source_record_id = record.source_record_id.clone();
    let observed_at_unix_ms = record.observed_at_unix_ms;
    let normalized = connector.normalize(record, tenant_id, ingested_at_unix_ms)?;
    normalized
        .event
        .validate()
        .map_err(|_| IngestionError::InvalidRecord)?;
    if normalized.event.tenant_id != tenant_id
        || normalized.event.source != connector.descriptor().connector_id
        || normalized.event.source_event_id != source_record_id
        || normalized.event.observed_at_unix_ms != observed_at_unix_ms
        || normalized.event.ingested_at_unix_ms != ingested_at_unix_ms
    {
        return Err(IngestionError::ConnectorSourceMismatch);
    }
    for item in &normalized.evidence {
        item.validate().map_err(|_| IngestionError::InvalidRecord)?;
        if item.tenant_id != tenant_id
            || item.source != connector.descriptor().connector_id
            || item.source_record_id != source_record_id
            || item.event_id != normalized.event.event_id
        {
            return Err(IngestionError::ConnectorSourceMismatch);
        }
    }
    Ok(normalized)
}

#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct IngestionBatch {
    pub events: Vec<SecurityEvent>,
    pub evidence: Vec<EvidenceRecord>,
}

impl IngestionBatch {
    pub fn validate(&self) -> Result<(), IngestionError> {
        if self.events.is_empty() || self.events.len() > MAX_EVENTS_PER_BATCH {
            return Err(IngestionError::InvalidBatchSize);
        }
        if self.evidence.len() > MAX_EVIDENCE_PER_BATCH {
            return Err(IngestionError::TooManyEvidenceRecords);
        }

        let mut event_ids = HashSet::with_capacity(self.events.len());
        for event in &self.events {
            event
                .validate()
                .map_err(|_| IngestionError::InvalidRecord)?;
            if !event_ids.insert(event.event_id.as_str()) {
                return Err(IngestionError::DuplicateEventId);
            }
        }

        let mut evidence_ids = HashSet::with_capacity(self.evidence.len());
        for item in &self.evidence {
            item.validate().map_err(|_| IngestionError::InvalidRecord)?;
            if !evidence_ids.insert(item.evidence_id.as_str()) {
                return Err(IngestionError::DuplicateEvidenceId);
            }
        }

        // Count the complete serialized batch, including metadata and JSON overhead.
        let encoded = serde_json::to_vec(self).map_err(|_| IngestionError::InvalidRecord)?;
        if encoded.len() > MAX_BATCH_PAYLOAD_BYTES {
            return Err(IngestionError::BatchTooLarge);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestionError {
    InvalidIdentifier,
    InvalidBatchSize,
    TooManyEvidenceRecords,
    RecordTooLarge,
    BatchTooLarge,
    InvalidRecord,
    DuplicateEventId,
    DuplicateEvidenceId,
    ConnectorSourceMismatch,
    TenantMismatch,
    PersistenceFailed,
    RollbackFailed,
}

impl fmt::Display for IngestionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidIdentifier => "connector descriptor contains an invalid identifier",
            Self::InvalidBatchSize => "ingestion batch must contain between 1 and 100 events",
            Self::TooManyEvidenceRecords => "ingestion batch exceeds 200 evidence records",
            Self::RecordTooLarge => "raw source record exceeds the 1 MiB limit",
            Self::BatchTooLarge => "serialized ingestion batch exceeds the 8 MiB limit",
            Self::InvalidRecord => "one or more normalized records failed contract validation",
            Self::DuplicateEventId => "ingestion batch contains duplicate event identifiers",
            Self::DuplicateEvidenceId => "ingestion batch contains duplicate evidence identifiers",
            Self::ConnectorSourceMismatch => {
                "normalized event source does not match connector identity"
            }
            Self::TenantMismatch => "record tenant does not match the verified tenant session",
            Self::PersistenceFailed => "security ingestion persistence failed",
            Self::RollbackFailed => "security ingestion savepoint rollback failed",
        })
    }
}

impl std::error::Error for IngestionError {}

fn validate_label(value: &str, max_bytes: usize) -> Result<(), IngestionError> {
    if value.trim().is_empty() || value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(IngestionError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_connector_batch(
    connector: &ConnectorDescriptor,
    batch: &IngestionBatch,
) -> Result<(), IngestionError> {
    connector.validate()?;
    batch.validate()?;
    if batch
        .events
        .iter()
        .any(|event| event.source != connector.connector_id)
        || batch
            .evidence
            .iter()
            .any(|item| item.source != connector.connector_id)
    {
        return Err(IngestionError::ConnectorSourceMismatch);
    }

    // Evidence in this ingestion unit must describe the exact source record
    // represented by an event in the same batch, not an unrelated event.
    for item in &batch.evidence {
        let event = batch
            .events
            .iter()
            .find(|event| event.event_id == item.event_id)
            .ok_or(IngestionError::ConnectorSourceMismatch)?;
        if item.source != event.source || item.source_record_id != event.source_event_id {
            return Err(IngestionError::ConnectorSourceMismatch);
        }
    }
    Ok(())
}

/// Persist a validated batch using the caller's already-verified tenant
/// transaction. The connector identity is checked against every normalized
/// event/evidence source before any database write.
pub async fn ingest_batch(
    session: &mut TenantSession,
    connector: &ConnectorDescriptor,
    batch: &IngestionBatch,
) -> Result<(), IngestionError> {
    validate_connector_batch(connector, batch)?;
    let tenant_id = session.context().tenant_id().to_owned();

    if batch
        .events
        .iter()
        .any(|event| event.tenant_id != tenant_id)
        || batch
            .evidence
            .iter()
            .any(|item| item.tenant_id != tenant_id)
    {
        return Err(IngestionError::TenantMismatch);
    }

    // A nested SQLx transaction is a PostgreSQL savepoint. Any failed insert
    // rolls back the complete batch without poisoning the caller's outer session.
    let mut savepoint = session
        .transaction()
        .begin()
        .await
        .map_err(|_| IngestionError::PersistenceFailed)?;

    let write_result = async {
        for event in &batch.events {
            insert_security_event_in_transaction(&mut savepoint, &tenant_id, event)
                .await
                .map_err(map_store_error)?;
        }
        for evidence in &batch.evidence {
            insert_evidence_record_in_transaction(&mut savepoint, &tenant_id, evidence)
                .await
                .map_err(map_store_error)?;
        }
        Ok::<(), IngestionError>(())
    }
    .await;

    match write_result {
        Ok(()) => savepoint
            .commit()
            .await
            .map_err(|_| IngestionError::PersistenceFailed),
        Err(error) => match savepoint.rollback().await {
            Ok(()) => Err(error),
            Err(_) => Err(IngestionError::RollbackFailed),
        },
    }
}

fn map_store_error(error: SecurityStoreError) -> IngestionError {
    match error {
        SecurityStoreError::TenantMismatch => IngestionError::TenantMismatch,
        SecurityStoreError::InvalidContract => IngestionError::InvalidRecord,
        SecurityStoreError::Database => IngestionError::PersistenceFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_event::{
        EVIDENCE_SCHEMA_VERSION, SECURITY_EVENT_SCHEMA_VERSION, SecuritySeverity,
    };

    struct TestConnector {
        descriptor: ConnectorDescriptor,
        spoof_source: bool,
    }

    impl SecurityEventConnector for TestConnector {
        fn descriptor(&self) -> &ConnectorDescriptor {
            &self.descriptor
        }

        fn normalize(
            &self,
            record: RawSecurityRecord,
            tenant_id: &str,
            ingested_at_unix_ms: i64,
        ) -> Result<NormalizedSecurityRecord, IngestionError> {
            let mut normalized_event = event("event-1");
            normalized_event.tenant_id = tenant_id.to_owned();
            normalized_event.source_event_id = record.source_record_id.clone();
            normalized_event.observed_at_unix_ms = record.observed_at_unix_ms;
            normalized_event.ingested_at_unix_ms = ingested_at_unix_ms;
            if self.spoof_source {
                normalized_event.source = "spoofed-source".into();
            }
            let mut normalized_evidence = evidence("evidence-1");
            normalized_evidence.tenant_id = tenant_id.to_owned();
            normalized_evidence.source_record_id = record.source_record_id;
            Ok(NormalizedSecurityRecord {
                event: normalized_event,
                evidence: vec![normalized_evidence],
            })
        }
    }

    fn test_connector(spoof_source: bool) -> TestConnector {
        TestConnector {
            descriptor: ConnectorDescriptor {
                connector_id: "edr".into(),
                display_name: "Test EDR".into(),
                version: "1".into(),
            },
            spoof_source,
        }
    }

    fn event(id: &str) -> SecurityEvent {
        SecurityEvent {
            schema_version: SECURITY_EVENT_SCHEMA_VERSION,
            tenant_id: "tenant-a".into(),
            event_id: id.into(),
            source: "edr".into(),
            source_event_id: format!("source-{id}"),
            event_type: "process.execution".into(),
            severity: SecuritySeverity::High,
            observed_at_unix_ms: 1_800_000_000_000,
            ingested_at_unix_ms: 1_800_000_000_100,
            source_version: "connector-1".into(),
            attributes: serde_json::json!({"process":"example"}),
        }
    }

    fn evidence(id: &str) -> EvidenceRecord {
        EvidenceRecord {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            tenant_id: "tenant-a".into(),
            evidence_id: id.into(),
            event_id: "event-1".into(),
            source: "edr".into(),
            source_record_id: format!("record-{id}"),
            sha256: "a".repeat(64),
            media_type: "application/json".into(),
            captured_at_unix_ms: 1_800_000_000_000,
            collector_version: "connector-1".into(),
        }
    }

    #[test]
    fn normalizes_records_with_trusted_tenant_and_connector_provenance() {
        let record = RawSecurityRecord {
            source_record_id: "source-1".into(),
            observed_at_unix_ms: 1_800_000_000_000,
            payload: serde_json::json!({"process": "example"}),
        };
        let normalized = normalize_record(
            &test_connector(false),
            record,
            "tenant-a",
            1_800_000_000_100,
        )
        .unwrap();
        assert_eq!(normalized.event.tenant_id, "tenant-a");
        assert_eq!(normalized.event.source, "edr");
        assert_eq!(normalized.evidence[0].event_id, normalized.event.event_id);
    }

    #[test]
    fn rejects_connector_that_spoofs_normalized_source() {
        let record = RawSecurityRecord {
            source_record_id: "source-1".into(),
            observed_at_unix_ms: 1_800_000_000_000,
            payload: serde_json::json!({"process": "example"}),
        };
        assert_eq!(
            normalize_record(&test_connector(true), record, "tenant-a", 1_800_000_000_100,),
            Err(IngestionError::ConnectorSourceMismatch)
        );
    }

    #[test]
    fn rejects_connector_that_rewrites_source_record_provenance() {
        struct RewritingConnector(TestConnector);

        impl SecurityEventConnector for RewritingConnector {
            fn descriptor(&self) -> &ConnectorDescriptor {
                self.0.descriptor()
            }

            fn normalize(
                &self,
                record: RawSecurityRecord,
                tenant_id: &str,
                ingested_at_unix_ms: i64,
            ) -> Result<NormalizedSecurityRecord, IngestionError> {
                let mut normalized = self.0.normalize(record, tenant_id, ingested_at_unix_ms)?;
                normalized.event.source_event_id = "forged-source-record".into();
                normalized.evidence[0].source_record_id = "forged-source-record".into();
                Ok(normalized)
            }
        }

        let record = RawSecurityRecord {
            source_record_id: "source-1".into(),
            observed_at_unix_ms: 1_800_000_000_000,
            payload: serde_json::json!({"process": "example"}),
        };
        assert_eq!(
            normalize_record(
                &RewritingConnector(test_connector(false)),
                record,
                "tenant-a",
                1_800_000_000_100,
            ),
            Err(IngestionError::ConnectorSourceMismatch)
        );
    }

    #[test]
    fn rejects_connector_that_rewrites_source_observation_time() {
        struct RewritingConnector(TestConnector);

        impl SecurityEventConnector for RewritingConnector {
            fn descriptor(&self) -> &ConnectorDescriptor {
                self.0.descriptor()
            }

            fn normalize(
                &self,
                record: RawSecurityRecord,
                tenant_id: &str,
                ingested_at_unix_ms: i64,
            ) -> Result<NormalizedSecurityRecord, IngestionError> {
                let mut normalized = self.0.normalize(record, tenant_id, ingested_at_unix_ms)?;
                normalized.event.observed_at_unix_ms += 1;
                Ok(normalized)
            }
        }

        let record = RawSecurityRecord {
            source_record_id: "source-1".into(),
            observed_at_unix_ms: 1_800_000_000_000,
            payload: serde_json::json!({"process": "example"}),
        };
        assert_eq!(
            normalize_record(
                &RewritingConnector(test_connector(false)),
                record,
                "tenant-a",
                1_800_000_000_100,
            ),
            Err(IngestionError::ConnectorSourceMismatch)
        );
    }

    #[test]
    fn rejects_batch_when_metadata_pushes_full_serialization_over_limit() {
        let mut events = Vec::with_capacity(8);
        for index in 0..8 {
            let mut value = event(&format!("event-{index}"));
            value.attributes = serde_json::json!({"payload": "x".repeat(1_048_500)});
            events.push(value);
        }
        let batch = IngestionBatch {
            events,
            evidence: vec![],
        };

        let attributes_only_bytes: usize = batch
            .events
            .iter()
            .map(|value| serde_json::to_vec(&value.attributes).unwrap().len())
            .sum();
        assert!(attributes_only_bytes <= MAX_BATCH_PAYLOAD_BYTES);
        assert!(serde_json::to_vec(&batch).unwrap().len() > MAX_BATCH_PAYLOAD_BYTES);
        assert_eq!(batch.validate(), Err(IngestionError::BatchTooLarge));
    }

    #[test]
    fn accepts_a_valid_batch() {
        let batch = IngestionBatch {
            events: vec![event("event-1")],
            evidence: vec![evidence("evidence-1")],
        };
        assert_eq!(batch.validate(), Ok(()));
    }

    #[test]
    fn rejects_empty_and_oversized_batches() {
        assert_eq!(
            IngestionBatch::default().validate(),
            Err(IngestionError::InvalidBatchSize)
        );
        let batch = IngestionBatch {
            events: (0..=MAX_EVENTS_PER_BATCH)
                .map(|i| event(&format!("event-{i}")))
                .collect(),
            evidence: vec![],
        };
        assert_eq!(batch.validate(), Err(IngestionError::InvalidBatchSize));
    }

    #[test]
    fn rejects_duplicate_event_and_evidence_ids() {
        let events = IngestionBatch {
            events: vec![event("same"), event("same")],
            evidence: vec![],
        };
        assert_eq!(events.validate(), Err(IngestionError::DuplicateEventId));
        let items = IngestionBatch {
            events: vec![event("event-1")],
            evidence: vec![evidence("same"), evidence("same")],
        };
        assert_eq!(items.validate(), Err(IngestionError::DuplicateEvidenceId));
    }

    #[test]
    fn rejects_invalid_connector_descriptors() {
        let descriptor = ConnectorDescriptor {
            connector_id: "edr\nspoof".into(),
            display_name: "EDR".into(),
            version: "1".into(),
        };
        assert_eq!(
            descriptor.validate(),
            Err(IngestionError::InvalidIdentifier)
        );
    }

    #[test]
    fn rejects_records_from_a_different_connector() {
        let connector = ConnectorDescriptor {
            connector_id: "other-edr".into(),
            display_name: "Other EDR".into(),
            version: "1".into(),
        };
        let batch = IngestionBatch {
            events: vec![event("event-1")],
            evidence: vec![evidence("evidence-1")],
        };
        assert_eq!(
            validate_connector_batch(&connector, &batch),
            Err(IngestionError::ConnectorSourceMismatch)
        );
    }

    #[test]
    fn rejects_evidence_not_bound_to_its_batch_event_source_record() {
        let mut item = evidence("evidence-1");
        item.source_record_id = "different-source-record".into();
        let batch = IngestionBatch {
            events: vec![event("event-1")],
            evidence: vec![item],
        };
        assert_eq!(
            validate_connector_batch(&test_connector(false).descriptor, &batch),
            Err(IngestionError::ConnectorSourceMismatch)
        );
    }

    #[test]
    fn rejects_evidence_referencing_event_outside_batch() {
        let mut item = evidence("evidence-1");
        item.event_id = "event-not-in-batch".into();
        let batch = IngestionBatch {
            events: vec![event("event-1")],
            evidence: vec![item],
        };
        assert_eq!(
            validate_connector_batch(&test_connector(false).descriptor, &batch),
            Err(IngestionError::ConnectorSourceMismatch)
        );
    }

    #[test]
    fn rejects_raw_records_with_invalid_metadata_or_oversized_payload() {
        let invalid_timestamp = RawSecurityRecord {
            source_record_id: "record-1".into(),
            observed_at_unix_ms: 0,
            payload: serde_json::json!({"ok": true}),
        };
        assert_eq!(
            invalid_timestamp.validate(),
            Err(IngestionError::InvalidRecord)
        );

        let oversized = RawSecurityRecord {
            source_record_id: "record-2".into(),
            observed_at_unix_ms: 1_800_000_000_000,
            payload: serde_json::json!({"body": "x".repeat(MAX_RAW_RECORD_BYTES)}),
        };
        assert_eq!(oversized.validate(), Err(IngestionError::RecordTooLarge));
    }

    #[test]
    fn rejects_aggregate_batch_payload_over_limit() {
        let batch = IngestionBatch {
            events: (0..10)
                .map(|i| {
                    let mut value = event(&format!("event-{i}"));
                    value.attributes = serde_json::json!({"body": "x".repeat(900_000)});
                    value
                })
                .collect(),
            evidence: vec![],
        };
        assert_eq!(batch.validate(), Err(IngestionError::BatchTooLarge));
    }

    #[test]
    fn rejects_too_many_evidence_records() {
        let batch = IngestionBatch {
            events: vec![event("event-1")],
            evidence: (0..=MAX_EVIDENCE_PER_BATCH)
                .map(|i| evidence(&format!("evidence-{i}")))
                .collect(),
        };
        assert_eq!(
            batch.validate(),
            Err(IngestionError::TooManyEvidenceRecords)
        );
    }

    #[tokio::test]
    async fn rolls_back_events_when_evidence_insert_fails() {
        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            eprintln!("skipping PostgreSQL rollback regression test: DATABASE_URL is not set");
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .unwrap();
        let identity = crate::tenant_session::VerifiedOidcIdentity::from_verified_claims(
            "https://idp.example",
            "subject-a",
        )
        .unwrap();
        let mut session = crate::tenant_session::begin_tenant_session(&pool, &identity, "tenant-a")
            .await
            .unwrap();

        // The migration contract fixture seeds this key. Assert the collision
        // exists so this test cannot pass because of an unrelated DB failure.
        let existing_evidence: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegis_control_plane.security_evidence
             WHERE tenant_id = $1 AND evidence_id = $2",
        )
        .bind("tenant-a")
        .bind("evidence-a")
        .fetch_one(&mut **session.transaction())
        .await
        .unwrap();
        assert_eq!(existing_evidence, 1, "expected seeded evidence collision");

        let mut event = event("event-atomic-rollback");
        event.source_event_id = "source-atomic-rollback".into();
        let mut evidence = evidence("evidence-a");
        evidence.event_id = event.event_id.clone();
        evidence.source_record_id = event.source_event_id.clone();
        let batch = IngestionBatch {
            events: vec![event.clone()],
            evidence: vec![evidence],
        };
        let connector = ConnectorDescriptor {
            connector_id: "edr".into(),
            display_name: "Test EDR".into(),
            version: "1".into(),
        };

        assert_eq!(
            ingest_batch(&mut session, &connector, &batch).await,
            Err(IngestionError::PersistenceFailed)
        );

        let remaining: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegis_control_plane.security_events
             WHERE tenant_id = $1 AND event_id = $2",
        )
        .bind("tenant-a")
        .bind(&event.event_id)
        .fetch_one(&mut **session.transaction())
        .await
        .unwrap();
        assert_eq!(remaining, 0, "failed batch left its event row behind");

        let evidence_remaining: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegis_control_plane.security_evidence
             WHERE tenant_id = $1 AND evidence_id = $2",
        )
        .bind("tenant-a")
        .bind("evidence-a")
        .fetch_one(&mut **session.transaction())
        .await
        .unwrap();
        assert_eq!(
            evidence_remaining, 1,
            "failed batch altered the pre-existing evidence row"
        );

        // The caller's outer tenant transaction remains usable after savepoint rollback.
        session.commit().await.unwrap();
        pool.close().await;
    }
}
