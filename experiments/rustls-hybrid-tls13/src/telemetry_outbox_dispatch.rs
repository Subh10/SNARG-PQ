use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

const MAX_WORKER_ID_BYTES: usize = 200;
const MAX_ERROR_CODE_BYTES: usize = 200;
const MAX_BACKOFF_SECONDS: i64 = 3600;

#[derive(Clone, Debug)]
pub struct LeasedTelemetryEvent {
    pub outbox_id: Uuid,
    pub tenant_id: String,
    pub producer_id: String,
    pub event_id: Uuid,
    pub event_type: String,
    pub schema_version: i32,
    pub occurred_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub severity: String,
    pub payload: Value,
    pub payload_digest: Vec<u8>,
    pub worker_id: String,
    pub fencing_token: i64,
    pub attempt: i32,
    pub lease_expires_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryFailureOutcome { RetryScheduled, DeadLettered }

#[derive(Clone)]
pub struct TelemetryOutboxRepository { pool: PgPool }

impl TelemetryOutboxRepository {
    pub fn new(pool: PgPool) -> Self { Self { pool } }

    /// Claims one event for the authenticated tenant. The caller must connect
    /// as that tenant's trusted PostgreSQL LOGIN; tenant IDs are never inputs.
    pub async fn claim_one(
        &self,
        worker_id: &str,
        lease_duration: Duration,
        max_attempts: i32,
    ) -> Result<Option<LeasedTelemetryEvent>, sqlx::Error> {
        if worker_id.trim().is_empty() || worker_id.len() > MAX_WORKER_ID_BYTES
            || lease_duration <= Duration::zero()
            || lease_duration > Duration::minutes(15)
            || !(1..=100).contains(&max_attempts) {
            return Err(sqlx::Error::Protocol("invalid telemetry lease parameters".into()));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL ROLE snarg_tenant_runtime").execute(&mut *tx).await?;
        // A worker may crash on its final permitted attempt. Expired final
        // leases must be terminalized rather than stranded forever.
        sqlx::query(
            "UPDATE aegis_authority.telemetry_outbox
             SET status='dead_letter',lease_owner=NULL,lease_expires_at=NULL,
                 last_error_code='lease_expired_max_attempts',updated_at=clock_timestamp()
             WHERE tenant_id=aegis_authority.current_tenant_id()
               AND status='leased' AND lease_expires_at <= clock_timestamp()
               AND attempts >= $1"
        ).bind(max_attempts).execute(&mut *tx).await?;
        let row = sqlx::query(
            r#"WITH candidate AS (
                 SELECT outbox_id
                 FROM aegis_authority.telemetry_outbox
                 WHERE tenant_id = aegis_authority.current_tenant_id()
                   AND attempts < $2
                   AND ((status = 'pending' AND available_at <= clock_timestamp())
                     OR (status = 'leased' AND lease_expires_at <= clock_timestamp()))
                 ORDER BY available_at, created_at, outbox_id
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
               )
               UPDATE aegis_authority.telemetry_outbox AS o
               SET status='leased', attempts=o.attempts+1,
                   lease_owner=$1,
                   lease_expires_at=clock_timestamp()+($3 * interval '1 second'),
                   fencing_token=o.fencing_token+1,
                   updated_at=clock_timestamp()
               FROM candidate c
               WHERE o.outbox_id=c.outbox_id
               RETURNING o.outbox_id,o.tenant_id,o.producer_id,o.event_id,
                         o.fencing_token,o.attempts,o.lease_expires_at"#
        )
        .bind(worker_id).bind(max_attempts)
        .bind(lease_duration.num_seconds())
        .fetch_optional(&mut *tx).await?;

        let Some(row) = row else { tx.commit().await?; return Ok(None); };
        let outbox_id: Uuid = row.try_get("outbox_id")?;
        let tenant_id: String = row.try_get("tenant_id")?;
        let producer_id: String = row.try_get("producer_id")?;
        let event_id: Uuid = row.try_get("event_id")?;
        let fencing_token: i64 = row.try_get("fencing_token")?;
        let attempt: i32 = row.try_get("attempts")?;
        let lease_expires_at: DateTime<Utc> = row.try_get("lease_expires_at")?;
        let event = sqlx::query(
            r#"SELECT event_type,schema_version,occurred_at,received_at,severity,payload,payload_digest
               FROM aegis_authority.telemetry_events
               WHERE tenant_id=aegis_authority.current_tenant_id()
                 AND producer_id=$1 AND event_id=$2"#
        ).bind(&producer_id).bind(event_id).fetch_one(&mut *tx).await?;
        let leased = LeasedTelemetryEvent {
            outbox_id, tenant_id, producer_id, event_id,
            event_type: event.try_get("event_type")?,
            schema_version: event.try_get("schema_version")?,
            occurred_at: event.try_get("occurred_at")?,
            received_at: event.try_get("received_at")?,
            severity: event.try_get("severity")?,
            payload: event.try_get("payload")?,
            payload_digest: event.try_get("payload_digest")?,
            worker_id: worker_id.to_owned(), fencing_token, attempt, lease_expires_at,
        };
        tx.commit().await?;
        Ok(Some(leased))
    }

    /// Acknowledges only the currently active lease generation.
    pub async fn mark_published(
        &self, lease: &LeasedTelemetryEvent,
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL ROLE snarg_tenant_runtime").execute(&mut *tx).await?;
        let result = sqlx::query(
            r#"UPDATE aegis_authority.telemetry_outbox
               SET status='published',published_at=clock_timestamp(),
                   lease_owner=NULL,lease_expires_at=NULL,last_error_code=NULL,
                   updated_at=clock_timestamp()
               WHERE outbox_id=$1
                 AND tenant_id=aegis_authority.current_tenant_id()
                 AND status='leased' AND lease_owner=$2 AND fencing_token=$3
                 AND lease_expires_at > clock_timestamp()"#
        ).bind(lease.outbox_id).bind(&lease.worker_id).bind(lease.fencing_token)
         .execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(result.rows_affected() == 1)
    }

    /// Schedules bounded exponential retry or moves the event to dead-letter.
    /// Error codes are identifiers only; callers must not pass raw error text.
    pub async fn record_failure(
        &self, lease: &LeasedTelemetryEvent, error_code: &str, max_attempts: i32,
    ) -> Result<Option<DeliveryFailureOutcome>, sqlx::Error> {
        if error_code.is_empty() || error_code.len() > MAX_ERROR_CODE_BYTES
            || !error_code.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !(1..=100).contains(&max_attempts) {
            return Err(sqlx::Error::Protocol("invalid outbox failure metadata".into()));
        }
        let dead = lease.attempt >= max_attempts;
        let delay = 2_i64.saturating_pow(lease.attempt.min(20) as u32).min(MAX_BACKOFF_SECONDS);
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL ROLE snarg_tenant_runtime").execute(&mut *tx).await?;
        let result = sqlx::query(
            r#"UPDATE aegis_authority.telemetry_outbox
               SET status=CASE WHEN $4 THEN 'dead_letter' ELSE 'pending' END,
                   available_at=CASE WHEN $4 THEN available_at
                     ELSE clock_timestamp()+($5 * interval '1 second') END,
                   lease_owner=NULL,lease_expires_at=NULL,last_error_code=$6,
                   updated_at=clock_timestamp()
               WHERE outbox_id=$1
                 AND tenant_id=aegis_authority.current_tenant_id()
                 AND status='leased' AND lease_owner=$2 AND fencing_token=$3
                 AND lease_expires_at > clock_timestamp()"#
        ).bind(lease.outbox_id).bind(&lease.worker_id).bind(lease.fencing_token)
         .bind(dead).bind(delay).bind(error_code).execute(&mut *tx).await?;
        tx.commit().await?;
        if result.rows_affected() == 0 { return Ok(None); }
        Ok(Some(if dead { DeliveryFailureOutcome::DeadLettered } else { DeliveryFailureOutcome::RetryScheduled }))
    }
}

