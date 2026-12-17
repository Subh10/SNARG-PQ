use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_CLOCK_SKEW: Duration = Duration::hours(24);

#[derive(Clone, Debug)]
pub struct TelemetryEvent {
    pub event_id: Uuid,
    pub event_type: String,
    pub schema_version: i32,
    pub occurred_at: DateTime<Utc>,
    pub correlation_id: Option<String>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub parent_span_id: Option<String>,
    pub sequence_number: Option<i64>,
    pub severity: String,
    pub payload: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IngestOutcome { Accepted, Duplicate }

pub struct AuthenticatedTelemetryIngestor { pool: PgPool }

impl AuthenticatedTelemetryIngestor {
    pub fn new(pool: PgPool) -> Self { Self { pool } }

    /// Service-layer API; caller must use a tenant-specific PostgreSQL LOGIN.
    /// Never log credential_secret or include it in error messages.
    pub async fn ingest(
        &self,
        producer_id: &str,
        credential_secret: &str,
        event: &TelemetryEvent,
    ) -> Result<IngestOutcome, sqlx::Error> {
        if producer_id.trim().is_empty() || producer_id.len() > 200
            || !(32..=256).contains(&credential_secret.len())
            || event.event_type.trim().is_empty() || event.event_type.len() > 200
            || event.schema_version <= 0
            || !matches!(event.severity.as_str(), "debug" | "info" | "notice" | "warning" | "error" | "critical")
            || event.payload.as_object().is_none()
        {
            return Err(sqlx::Error::Protocol("invalid telemetry envelope".into()));
        }
        let payload_bytes = serde_json::to_vec(&event.payload)
            .map_err(|_| sqlx::Error::Protocol("payload serialization failed".into()))?;
        if payload_bytes.len() > MAX_PAYLOAD_BYTES || contains_secret_key(&event.payload) {
            return Err(sqlx::Error::Protocol("payload rejected by size or secret-field policy".into()));
        }
        if (Utc::now() - event.occurred_at).abs() > MAX_CLOCK_SKEW {
            return Err(sqlx::Error::Protocol("event timestamp outside allowed clock skew".into()));
        }
        for (value, length) in [(event.trace_id.as_deref(),32usize),(event.span_id.as_deref(),16usize),(event.parent_span_id.as_deref(),16usize)] {
            if let Some(value) = value {
                if value.len() != length || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(sqlx::Error::Protocol("invalid trace identifier".into()));
                }
            }
        }
        if event.correlation_id.as_ref().is_some_and(|v| v.len() > 200)
            || event.sequence_number.is_some_and(|v| v < 0) {
            return Err(sqlx::Error::Protocol("invalid correlation or sequence field".into()));
        }

        let digest_input = serde_json::to_vec(&serde_json::json!({
            "event_type":event.event_type,"schema_version":event.schema_version,
            "occurred_at":event.occurred_at,"correlation_id":event.correlation_id,
            "trace_id":event.trace_id,"span_id":event.span_id,
            "parent_span_id":event.parent_span_id,"sequence_number":event.sequence_number,
            "severity":event.severity,"payload":event.payload
        })).map_err(|_| sqlx::Error::Protocol("envelope serialization failed".into()))?;
        let digest = Sha256::digest(digest_input);
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL ROLE snarg_tenant_runtime").execute(&mut *tx).await?;
        let tenant_id: String = sqlx::query_scalar(
            "SELECT aegis_authority.current_tenant_id()"
        ).fetch_one(&mut *tx).await?;

        let producer = sqlx::query(
            "SELECT producer_type, environment, credential_digest, allowed_event_types
             FROM aegis_authority.telemetry_producers
             WHERE tenant_id=aegis_authority.current_tenant_id()
               AND producer_id=$1 AND status='active'
               AND (expires_at IS NULL OR expires_at > clock_timestamp())"
        ).bind(producer_id).fetch_optional(&mut *tx).await?
         .ok_or_else(|| sqlx::Error::Protocol("producer authentication failed".into()))?;
        let stored: Vec<u8> = producer.try_get("credential_digest")?;
        let supplied = Sha256::digest(credential_secret.as_bytes());
        if stored.len() != supplied.len() || !bool::from(stored.as_slice().ct_eq(supplied.as_slice())) {
            return Err(sqlx::Error::Protocol("producer authentication failed".into()));
        }
        let producer_type: String = producer.try_get("producer_type")?;
        let environment: String = producer.try_get("environment")?;
        let allowed: Vec<String> = producer.try_get("allowed_event_types")?;
        if !allowed.iter().any(|item| item == &event.event_type) {
            return Err(sqlx::Error::Protocol("producer event type not authorized".into()));
        }

        let inserted: Option<Vec<u8>> = sqlx::query_scalar(
            "INSERT INTO aegis_authority.telemetry_events
             (tenant_id,producer_id,event_id,producer_type,environment,event_type,
              schema_version,occurred_at,correlation_id,trace_id,span_id,parent_span_id,
              sequence_number,severity,payload,payload_digest)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
             ON CONFLICT (tenant_id,producer_id,event_id) DO NOTHING
             RETURNING payload_digest"
        ).bind(&tenant_id).bind(producer_id).bind(event.event_id)
         .bind(producer_type).bind(environment).bind(&event.event_type)
         .bind(event.schema_version).bind(event.occurred_at).bind(&event.correlation_id)
         .bind(&event.trace_id).bind(&event.span_id).bind(&event.parent_span_id)
         .bind(event.sequence_number).bind(&event.severity).bind(&event.payload)
         .bind(digest.as_slice()).fetch_optional(&mut *tx).await?;

        if inserted.is_some() {
            sqlx::query(
                "INSERT INTO aegis_authority.telemetry_outbox(outbox_id,tenant_id,producer_id,event_id)
                 VALUES ($1,$2,$3,$4)"
            ).bind(Uuid::new_v4()).bind(&tenant_id).bind(producer_id)
             .bind(event.event_id).execute(&mut *tx).await?;
            tx.commit().await?;
            return Ok(IngestOutcome::Accepted);
        }
        let existing: Vec<u8> = sqlx::query_scalar(
            "SELECT payload_digest FROM aegis_authority.telemetry_events
             WHERE tenant_id=aegis_authority.current_tenant_id()
               AND producer_id=$1 AND event_id=$2"
        ).bind(producer_id).bind(event.event_id).fetch_one(&mut *tx).await?;
        if existing.len() == digest.len() && bool::from(existing.as_slice().ct_eq(digest.as_slice())) {
            tx.commit().await?;
            Ok(IngestOutcome::Duplicate)
        } else {
            Err(sqlx::Error::Protocol("event ID replay conflict".into()))
        }
    }
}

fn contains_secret_key(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            matches!(key.to_ascii_lowercase().as_str(),
                "password"|"secret"|"secret_id"|"access_token"|"refresh_token"|
                "authorization"|"private_key"|"client_secret")
                || contains_secret_key(child)
        }),
        Value::Array(items) => items.iter().any(contains_secret_key),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_nested_secret_fields() {
        assert!(contains_secret_key(&serde_json::json!({"nested":[{"access_token":"x"}]})));
        assert!(!contains_secret_key(&serde_json::json!({"model":"approved","decision":"deny"})));
    }
}
