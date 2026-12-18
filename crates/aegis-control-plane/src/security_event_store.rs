//! Tenant-session-bound persistence for normalized security events and evidence references.
//!
//! Tenant IDs are checked against the verified session context before writes.
//! PostgreSQL RLS and composite foreign keys remain independent database
//! backstops. Raw evidence bytes are deliberately not stored by this module.

use std::fmt;

use crate::{
    security_event::{EvidenceRecord, SecurityEvent, SecuritySeverity},
    tenant_session::TenantSession,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityStoreError {
    InvalidContract,
    TenantMismatch,
    Database,
}

impl fmt::Display for SecurityStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidContract => "security event or evidence contract validation failed",
            Self::TenantMismatch => "record tenant does not match the verified tenant session",
            Self::Database => "security event or evidence database operation failed",
        })
    }
}

impl std::error::Error for SecurityStoreError {}

fn severity_label(value: SecuritySeverity) -> &'static str {
    match value {
        SecuritySeverity::Informational => "informational",
        SecuritySeverity::Low => "low",
        SecuritySeverity::Medium => "medium",
        SecuritySeverity::High => "high",
        SecuritySeverity::Critical => "critical",
    }
}

fn validate_event_tenant(
    session: &TenantSession,
    event: &SecurityEvent,
) -> Result<(), SecurityStoreError> {
    event
        .validate()
        .map_err(|_| SecurityStoreError::InvalidContract)?;
    if event.tenant_id != session.context().tenant_id() {
        return Err(SecurityStoreError::TenantMismatch);
    }
    Ok(())
}

fn validate_evidence_tenant(
    session: &TenantSession,
    evidence: &EvidenceRecord,
) -> Result<(), SecurityStoreError> {
    evidence
        .validate()
        .map_err(|_| SecurityStoreError::InvalidContract)?;
    if evidence.tenant_id != session.context().tenant_id() {
        return Err(SecurityStoreError::TenantMismatch);
    }
    Ok(())
}

/// Insert one normalized event into the current verified tenant transaction.
/// Duplicate tenant/source/source-event identities are rejected, not overwritten.
pub async fn insert_security_event(
    session: &mut TenantSession,
    event: &SecurityEvent,
) -> Result<(), SecurityStoreError> {
    validate_event_tenant(session, event)?;
    let tenant_id = session.context().tenant_id().to_owned();

    sqlx::query(
        "INSERT INTO aegis_control_plane.security_events
            (tenant_id, event_id, schema_version, source, source_event_id,
             event_type, severity, observed_at, ingested_at, source_version, attributes)
         VALUES ($1, $2, $3, $4, $5, $6, $7,
                 to_timestamp($8::double precision / 1000.0),
                 to_timestamp($9::double precision / 1000.0), $10, $11)",
    )
    .bind(&tenant_id)
    .bind(&event.event_id)
    .bind(i16::try_from(event.schema_version).map_err(|_| SecurityStoreError::InvalidContract)?)
    .bind(&event.source)
    .bind(&event.source_event_id)
    .bind(&event.event_type)
    .bind(severity_label(event.severity))
    .bind(event.observed_at_unix_ms)
    .bind(event.ingested_at_unix_ms)
    .bind(&event.source_version)
    .bind(&event.attributes)
    .execute(&mut **session.transaction())
    .await
    .map_err(|_| SecurityStoreError::Database)?;

    Ok(())
}

/// Insert an evidence reference for an event in the same tenant.
/// The composite foreign key rejects missing or cross-tenant event references.
pub async fn insert_evidence_record(
    session: &mut TenantSession,
    evidence: &EvidenceRecord,
) -> Result<(), SecurityStoreError> {
    validate_evidence_tenant(session, evidence)?;
    let tenant_id = session.context().tenant_id().to_owned();

    sqlx::query(
        "INSERT INTO aegis_control_plane.security_evidence
            (tenant_id, evidence_id, schema_version, event_id, source,
             source_record_id, sha256, media_type, captured_at, collector_version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                 to_timestamp($9::double precision / 1000.0), $10)",
    )
    .bind(&tenant_id)
    .bind(&evidence.evidence_id)
    .bind(i16::try_from(evidence.schema_version).map_err(|_| SecurityStoreError::InvalidContract)?)
    .bind(&evidence.event_id)
    .bind(&evidence.source)
    .bind(&evidence.source_record_id)
    .bind(&evidence.sha256)
    .bind(&evidence.media_type)
    .bind(evidence.captured_at_unix_ms)
    .bind(&evidence.collector_version)
    .execute(&mut **session.transaction())
    .await
    .map_err(|_| SecurityStoreError::Database)?;

    Ok(())
}

/// Insert an event through the savepoint owned by a batch ingestion operation.
pub(crate) async fn insert_security_event_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: &str,
    event: &SecurityEvent,
) -> Result<(), SecurityStoreError> {
    event
        .validate()
        .map_err(|_| SecurityStoreError::InvalidContract)?;
    if event.tenant_id != tenant_id {
        return Err(SecurityStoreError::TenantMismatch);
    }
    sqlx::query(
        "INSERT INTO aegis_control_plane.security_events
            (tenant_id, event_id, schema_version, source, source_event_id,
             event_type, severity, observed_at, ingested_at, source_version, attributes)
         VALUES ($1, $2, $3, $4, $5, $6, $7,
                 to_timestamp($8::double precision / 1000.0),
                 to_timestamp($9::double precision / 1000.0), $10, $11)",
    )
    .bind(tenant_id)
    .bind(&event.event_id)
    .bind(i16::try_from(event.schema_version).map_err(|_| SecurityStoreError::InvalidContract)?)
    .bind(&event.source)
    .bind(&event.source_event_id)
    .bind(&event.event_type)
    .bind(severity_label(event.severity))
    .bind(event.observed_at_unix_ms)
    .bind(event.ingested_at_unix_ms)
    .bind(&event.source_version)
    .bind(&event.attributes)
    .execute(&mut **transaction)
    .await
    .map_err(|_| SecurityStoreError::Database)?;
    Ok(())
}

/// Insert evidence through the same savepoint as its event batch.
pub(crate) async fn insert_evidence_record_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: &str,
    evidence: &EvidenceRecord,
) -> Result<(), SecurityStoreError> {
    evidence
        .validate()
        .map_err(|_| SecurityStoreError::InvalidContract)?;
    if evidence.tenant_id != tenant_id {
        return Err(SecurityStoreError::TenantMismatch);
    }
    sqlx::query(
        "INSERT INTO aegis_control_plane.security_evidence
            (tenant_id, evidence_id, schema_version, event_id, source,
             source_record_id, sha256, media_type, captured_at, collector_version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                 to_timestamp($9::double precision / 1000.0), $10)",
    )
    .bind(tenant_id)
    .bind(&evidence.evidence_id)
    .bind(i16::try_from(evidence.schema_version).map_err(|_| SecurityStoreError::InvalidContract)?)
    .bind(&evidence.event_id)
    .bind(&evidence.source)
    .bind(&evidence.source_record_id)
    .bind(&evidence.sha256)
    .bind(&evidence.media_type)
    .bind(evidence.captured_at_unix_ms)
    .bind(&evidence.collector_version)
    .execute(&mut **transaction)
    .await
    .map_err(|_| SecurityStoreError::Database)?;
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_labels_match_database_constraint() {
        assert_eq!(
            severity_label(SecuritySeverity::Informational),
            "informational"
        );
        assert_eq!(severity_label(SecuritySeverity::Low), "low");
        assert_eq!(severity_label(SecuritySeverity::Medium), "medium");
        assert_eq!(severity_label(SecuritySeverity::High), "high");
        assert_eq!(severity_label(SecuritySeverity::Critical), "critical");
    }
}
