use std::{env, path::PathBuf, time::Duration};

use aws_config::{BehaviorVersion, Region};
use aws_sdk_s3::{
    Client as S3Client, config::Builder as S3ConfigBuilder, primitives::ByteStream,
    types::ObjectLockMode,
};
use aws_smithy_types::DateTime as AwsDateTime;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    types::Json,
};
use uuid::Uuid;

mod assurance;
pub use assurance::AssuranceReport;

#[derive(Clone)]
pub struct Config {
    pub database_url: Option<String>,
    pub database_ca: Option<PathBuf>,
    pub database_client_cert: Option<PathBuf>,
    pub database_client_key: Option<PathBuf>,
    pub archive_bucket: String,
    pub archive_endpoint: String,
    pub archive_region: String,
    pub retention_days: i64,
    pub openbao_addr: String,
    pub openbao_token: String,
    pub openbao_transit_key: String,
    pub tenant_stream: Option<String>,
}

fn required_env(name: &str) -> Result<String, String> {
    let value = env::var(name).map_err(|_| format!("{name} must be configured"))?;
    if value.trim().is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    Ok(value)
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let mut config = Self::from_archive_env()?;
        config.database_url = Some(required_env("SNARG_AUDIT_DATABASE_URL")?);
        config.database_ca = Some(PathBuf::from(required_env("SNARG_AUDIT_DATABASE_CA")?));
        config.database_client_cert = Some(PathBuf::from(required_env(
            "SNARG_AUDIT_DATABASE_CLIENT_CERT",
        )?));
        config.database_client_key = Some(PathBuf::from(required_env(
            "SNARG_AUDIT_DATABASE_CLIENT_KEY",
        )?));
        config.retention_days = required_env("SNARG_AUDIT_RETENTION_DAYS")?
            .parse::<i64>()
            .map_err(|_| "SNARG_AUDIT_RETENTION_DAYS must be a positive integer")?;
        if !(365..=36500).contains(&config.retention_days) {
            return Err(
                "SNARG_AUDIT_RETENTION_DAYS must be at least 365 days and no more than 36500"
                    .into(),
            );
        }
        config.tenant_stream = match required_env("SNARG_AUDIT_STREAM_KIND")?.as_str() {
            "system" => None,
            "tenant" => Some(required_env("SNARG_AUDIT_STREAM_TENANT")?),
            _ => return Err("SNARG_AUDIT_STREAM_KIND must be either tenant or system".into()),
        };
        if config.tenant_stream.as_deref().is_some_and(|tenant| {
            tenant.is_empty()
                || tenant.len() > 128
                || !tenant
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        }) {
            return Err("tenant stream ID must be canonical".into());
        }
        Ok(config)
    }

    pub fn from_archive_env() -> Result<Self, String> {
        fn required(name: &str) -> Result<String, String> {
            let value = env::var(name).map_err(|_| format!("{name} must be configured"))?;
            if value.trim().is_empty() {
                return Err(format!("{name} must not be empty"));
            }
            Ok(value)
        }
        let config = Self {
            database_url: None,
            database_ca: None,
            database_client_cert: None,
            database_client_key: None,
            archive_bucket: required("SNARG_AUDIT_ARCHIVE_BUCKET")?,
            archive_endpoint: required("SNARG_AUDIT_ARCHIVE_ENDPOINT")?,
            archive_region: required("SNARG_AUDIT_ARCHIVE_REGION")?,
            retention_days: 365,
            openbao_addr: required("SNARG_AUDIT_OPENBAO_ADDR")?,
            openbao_token: required("SNARG_AUDIT_OPENBAO_TOKEN")?,
            openbao_transit_key: required("SNARG_AUDIT_OPENBAO_TRANSIT_KEY")?,
            tenant_stream: None,
        };
        if !config.archive_endpoint.starts_with("https://")
            || !config.openbao_addr.starts_with("https://")
            || config.tenant_stream.as_deref().is_some_and(|tenant| {
                tenant.is_empty()
                    || tenant.len() > 128
                    || !tenant
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            })
        {
            return Err(
                "archive/OpenBao endpoints must use HTTPS and stream ID must be canonical".into(),
            );
        }
        Ok(config)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ClaimedEvent {
    pub event_id: i64,
    pub event_uuid: Uuid,
    pub stream_id: String,
    pub stream_sequence: i64,
    pub tenant_id: Option<String>,
    pub occurred_at: DateTime<Utc>,
    pub event_type: String,
    pub event_payload: Json<Value>,
    pub encoding_version: i16,
    pub lease_token: Uuid,
    pub lease_generation: i64,
    pub lease_expires_at: DateTime<Utc>,
}

#[derive(Serialize, Deserialize)]
struct CheckpointUnsigned {
    format_version: u16,
    stream_id: String,
    first_sequence: i64,
    sequence: i64,
    previous_checkpoint_sha256: String,
    batch_sha256: String,
    event_count: usize,
    last_event_uuid: Uuid,
    occurred_at: DateTime<Utc>,
    retention_until: DateTime<Utc>,
    signing_key_id: String,
}

#[derive(Serialize, Deserialize)]
struct SignedCheckpoint {
    checkpoint: CheckpointUnsigned,
    signature: String,
}

#[derive(Serialize)]
struct ArchiveEvent<'a> {
    event_uuid: Uuid,
    stream_id: &'a str,
    stream_sequence: i64,
    tenant_id: Option<&'a str>,
    occurred_at: DateTime<Utc>,
    event_type: &'a str,
    event_payload: &'a Value,
    encoding_version: i16,
}

#[derive(Serialize)]
struct ArchiveBatch<'a> {
    format_version: u16,
    stream_id: &'a str,
    first_sequence: i64,
    last_sequence: i64,
    events: &'a [ArchiveEvent<'a>],
}

#[derive(Deserialize)]
struct TransitSignResponse {
    data: TransitSignData,
}
#[derive(Deserialize)]
struct TransitSignData {
    signature: String,
}
#[derive(Deserialize)]
struct TransitVerifyResponse {
    data: TransitVerifyData,
}
#[derive(Deserialize)]
struct TransitVerifyData {
    valid: bool,
}

pub struct Exporter {
    config: Config,
    db: Option<PgPool>,
    s3: S3Client,
    http: reqwest::Client,
}

impl Exporter {
    pub async fn new(config: Config) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let db = if let (Some(url), Some(ca), Some(cert), Some(key)) = (
            config.database_url.as_deref(),
            config.database_ca.as_ref(),
            config.database_client_cert.as_ref(),
            config.database_client_key.as_ref(),
        ) {
            let options = url
                .parse::<PgConnectOptions>()?
                .ssl_mode(PgSslMode::VerifyFull)
                .ssl_root_cert(ca)
                .ssl_client_cert(cert)
                .ssl_client_key(key);
            Some(
                PgPoolOptions::new()
                    .max_connections(2)
                    .acquire_timeout(Duration::from_secs(5))
                    .connect_with(options)
                    .await?,
            )
        } else {
            None
        };

        let shared = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(config.archive_region.clone()))
            .load()
            .await;
        let s3_config = S3ConfigBuilder::from(&shared)
            .endpoint_url(&config.archive_endpoint)
            .force_path_style(true)
            .build();
        let s3 = S3Client::from_conf(s3_config);
        let http = reqwest::Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            config,
            db,
            s3,
            http,
        })
    }

    pub async fn export_once(&self) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
        let db = self
            .db
            .as_ref()
            .ok_or("export mode requires database workload identity configuration")?;
        let mut events: Vec<ClaimedEvent> = sqlx::query_as(
            "SELECT event_id, event_uuid, stream_id, stream_sequence, tenant_id, occurred_at, event_type, event_payload, encoding_version, lease_token, lease_generation, lease_expires_at FROM snarg_control.claim_authority_audit_outbox_v1($1, 100, 120)"
        )
        .bind(self.config.tenant_stream.as_deref())
        .fetch_all(db).await?;
        if events.is_empty() {
            return Ok(0);
        }
        events.sort_by_key(|event| event.stream_sequence);
        let first = events.first().expect("non-empty batch");
        let last = events.last().expect("non-empty batch");
        validate_claim_batch(&events)?;

        let previous_digest = if first.stream_sequence == 1 {
            "0".repeat(64)
        } else {
            self.load_and_verify_previous_checkpoint(&first.stream_id, first.stream_sequence - 1)
                .await?
        };
        let archive_events: Vec<ArchiveEvent<'_>> = events
            .iter()
            .map(|event| ArchiveEvent {
                event_uuid: event.event_uuid,
                stream_id: &event.stream_id,
                stream_sequence: event.stream_sequence,
                tenant_id: event.tenant_id.as_deref(),
                occurred_at: event.occurred_at,
                event_type: &event.event_type,
                event_payload: &event.event_payload.0,
                encoding_version: event.encoding_version,
            })
            .collect();
        let canonical_events = assurance::canonical_json(&serde_json::to_value(&archive_events)?)?;
        let batch_digest = hex::encode(Sha256::digest(&canonical_events));
        let retention_until = Utc::now() + chrono::Duration::days(self.config.retention_days);
        let checkpoint = CheckpointUnsigned {
            format_version: 1,
            stream_id: first.stream_id.clone(),
            first_sequence: first.stream_sequence,
            sequence: last.stream_sequence,
            previous_checkpoint_sha256: previous_digest,
            batch_sha256: batch_digest,
            event_count: events.len(),
            last_event_uuid: last.event_uuid,
            occurred_at: last.occurred_at,
            retention_until,
            signing_key_id: self.config.openbao_transit_key.clone(),
        };
        let checkpoint_bytes = serde_json::to_vec(&checkpoint)?;
        let signature = self.sign_checkpoint(&checkpoint_bytes).await?;
        let signed = SignedCheckpoint {
            checkpoint,
            signature,
        };
        let signed_bytes = serde_json::to_vec(&signed)?;
        let archive_batch = ArchiveBatch {
            format_version: 1,
            stream_id: &first.stream_id,
            first_sequence: first.stream_sequence,
            last_sequence: last.stream_sequence,
            events: &archive_events,
        };
        let batch_bytes = serde_json::to_vec(&archive_batch)?;
        let retention_date = AwsDateTime::from_secs(retention_until.timestamp());

        // Compliance retention is applied to both immutable event batch and signed checkpoint.
        self.put_locked(
            &format!(
                "batches/{}/{}-{}.json",
                first.stream_id, first.stream_sequence, last.stream_sequence
            ),
            batch_bytes,
            retention_date,
        )
        .await?;
        self.put_locked(
            &format!(
                "checkpoints/{}/{}.json",
                first.stream_id, last.stream_sequence
            ),
            signed_bytes,
            retention_date,
        )
        .await?;

        let ids: Vec<i64> = events.iter().map(|event| event.event_id).collect();
        let generations: Vec<i64> = events.iter().map(|event| event.lease_generation).collect();
        let acknowledged: i32 = sqlx::query_scalar(
            "SELECT acknowledged_count FROM snarg_control.acknowledge_authority_audit_outbox_v1($1, $2, $3)"
        )
        .bind(&ids).bind(&generations).bind(first.lease_token)
        .fetch_one(db).await?;
        if acknowledged as usize != events.len() {
            return Err(
                "database acknowledged a different event count than the archived batch".into(),
            );
        }
        Ok(events.len())
    }

    async fn put_locked(
        &self,
        key: &str,
        bytes: Vec<u8>,
        retain_until: AwsDateTime,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.s3
            .put_object()
            .bucket(&self.config.archive_bucket)
            .key(key)
            .body(ByteStream::from(bytes))
            .content_type("application/json")
            .object_lock_mode(ObjectLockMode::Compliance)
            .object_lock_retain_until_date(retain_until)
            .send()
            .await?;

        // Verify the server-applied retention after persistence; never ack
        // merely because a provider accepted the PUT request.
        let head = self
            .s3
            .head_object()
            .bucket(&self.config.archive_bucket)
            .key(key)
            .send()
            .await?;
        if head.object_lock_mode() != Some(&ObjectLockMode::Compliance) {
            return Err("archive object is not protected by Compliance Object Lock".into());
        }
        let actual_retention = head
            .object_lock_retain_until_date()
            .ok_or("archive object has no verified retention deadline")?;
        if actual_retention.secs() < retain_until.secs() {
            return Err(
                "archive provider applied a shorter retention deadline than requested".into(),
            );
        }
        Ok(())
    }

    async fn sign_checkpoint(
        &self,
        bytes: &[u8],
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let url = format!(
            "{}/v1/transit/sign/{}",
            self.config.openbao_addr.trim_end_matches('/'),
            self.config.openbao_transit_key
        );
        let response = self
            .http
            .post(url)
            .bearer_auth(&self.config.openbao_token)
            .json(&serde_json::json!({"input": STANDARD.encode(bytes)}))
            .send()
            .await?
            .error_for_status()?
            .json::<TransitSignResponse>()
            .await?;
        Ok(response.data.signature)
    }

    async fn load_and_verify_previous_checkpoint(
        &self,
        stream_id: &str,
        sequence: i64,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let key = format!("checkpoints/{stream_id}/{sequence}.json");
        let object = self
            .s3
            .get_object()
            .bucket(&self.config.archive_bucket)
            .key(key)
            .send()
            .await?;
        let bytes = object.body.collect().await?.into_bytes();
        let signed: SignedCheckpoint = serde_json::from_slice(&bytes)?;
        if signed.checkpoint.stream_id != stream_id || signed.checkpoint.sequence != sequence {
            return Err("previous archive checkpoint identity/sequence mismatch".into());
        }
        let canonical = serde_json::to_vec(&signed.checkpoint)?;
        let url = format!(
            "{}/v1/transit/verify/{}",
            self.config.openbao_addr.trim_end_matches('/'),
            self.config.openbao_transit_key
        );
        let result = self
            .http
            .post(url)
            .bearer_auth(&self.config.openbao_token)
            .json(&serde_json::json!({
                "input": STANDARD.encode(&canonical),
                "signature": signed.signature
            }))
            .send()
            .await?
            .error_for_status()?
            .json::<TransitVerifyResponse>()
            .await?;
        if !result.data.valid {
            return Err("previous external checkpoint signature is invalid".into());
        }

        // Verify that the immutable event batch still matches the signed digest;
        // a valid checkpoint alone does not prove the archived payload is intact.
        let batch_key = format!(
            "batches/{stream_id}/{}-{sequence}.json",
            signed.checkpoint.first_sequence
        );
        let batch_object = self
            .s3
            .get_object()
            .bucket(&self.config.archive_bucket)
            .key(batch_key)
            .send()
            .await?;
        let batch_bytes = batch_object.body.collect().await?.into_bytes();
        let batch: Value = serde_json::from_slice(&batch_bytes)?;
        if batch.get("stream_id").and_then(Value::as_str) != Some(stream_id)
            || batch.get("first_sequence").and_then(Value::as_i64)
                != Some(signed.checkpoint.first_sequence)
            || batch.get("last_sequence").and_then(Value::as_i64) != Some(sequence)
        {
            return Err("previous archive batch identity/sequence mismatch".into());
        }
        let archived_events = batch
            .get("events")
            .ok_or("previous archive batch has no event array")?;
        let archived_digest = hex::encode(Sha256::digest(serde_json::to_vec(archived_events)?));
        if archived_digest != signed.checkpoint.batch_sha256 {
            return Err(
                "previous immutable event batch digest does not match its signed checkpoint".into(),
            );
        }
        Ok(hex::encode(Sha256::digest(bytes)))
    }
}

pub fn validate_claim_batch(events: &[ClaimedEvent]) -> Result<(), &'static str> {
    if events.is_empty() {
        return Err("empty claim batch");
    }
    let first = &events[0];
    if events
        .iter()
        .any(|event| event.stream_id != first.stream_id || event.lease_token != first.lease_token)
    {
        return Err("mixed stream or lease token");
    }
    if events
        .windows(2)
        .any(|pair| pair[1].stream_sequence != pair[0].stream_sequence + 1)
    {
        return Err("non-contiguous sequence");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(sequence: i64) -> ClaimedEvent {
        ClaimedEvent {
            event_id: sequence,
            event_uuid: Uuid::from_u128(sequence as u128),
            stream_id: "tenant:fixture".into(),
            stream_sequence: sequence,
            tenant_id: Some("fixture".into()),
            occurred_at: DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap(),
            event_type: "authorization.decision".into(),
            event_payload: Json(serde_json::json!({"decision":"allow"})),
            encoding_version: 1,
            lease_token: Uuid::nil(),
            lease_generation: 1,
            lease_expires_at: DateTime::<Utc>::from_timestamp(1_800_000_120, 0).unwrap(),
        }
    }

    #[test]
    fn rejects_empty_and_gapped_claimed_batches() {
        assert_eq!(validate_claim_batch(&[]), Err("empty claim batch"));
        assert_eq!(
            validate_claim_batch(&[event(1), event(3)]),
            Err("non-contiguous sequence")
        );
    }

    #[test]
    fn accepts_one_contiguous_lease_batch() {
        assert!(validate_claim_batch(&[event(1), event(2)]).is_ok());
    }

    #[test]
    fn archive_projection_excludes_database_lease_credentials() {
        let event = event(1);
        let archived = ArchiveEvent {
            event_uuid: event.event_uuid,
            stream_id: &event.stream_id,
            stream_sequence: event.stream_sequence,
            tenant_id: event.tenant_id.as_deref(),
            occurred_at: event.occurred_at,
            event_type: &event.event_type,
            event_payload: &event.event_payload.0,
            encoding_version: event.encoding_version,
        };
        let value = serde_json::to_value(archived).unwrap();
        assert!(value.get("lease_token").is_none());
        assert!(value.get("lease_generation").is_none());
        assert!(value.get("lease_expires_at").is_none());
    }
}
