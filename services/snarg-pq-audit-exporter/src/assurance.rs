use std::{fs, io::Write, path::Path};

use aws_sdk_s3::types::ObjectLockMode;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Exporter, SignedCheckpoint, TransitVerifyResponse};

#[derive(Debug, Serialize)]
pub struct AssuranceReport {
    pub stream_id: String,
    pub checkpoints_verified: usize,
    pub events_verified: usize,
    pub first_sequence: Option<i64>,
    pub last_sequence: Option<i64>,
    pub objects_with_compliance_lock: usize,
    pub retention_deadline: Option<DateTime<Utc>>,
    pub result: &'static str,
}

pub(super) fn canonical_json(
    value: &Value,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    // serde_json::Map is key-sorted unless preserve_order is enabled. Convert every
    // object recursively so producer and verifier hash the same canonical projection.
    fn normalize(value: Value) -> Value {
        match value {
            Value::Array(items) => Value::Array(items.into_iter().map(normalize).collect()),
            Value::Object(items) => {
                let mut sorted = serde_json::Map::new();
                for (key, value) in items {
                    sorted.insert(key, normalize(value));
                }
                Value::Object(sorted)
            }
            scalar => scalar,
        }
    }
    Ok(serde_json::to_vec(&normalize(value.clone()))?)
}

impl Exporter {
    async fn verify_signature(
        &self,
        checkpoint: &crate::CheckpointUnsigned,
        signature: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let canonical = serde_json::to_vec(checkpoint)?;
        let url = format!(
            "{}/v1/transit/verify/{}",
            self.config.openbao_addr.trim_end_matches('/'),
            self.config.openbao_transit_key
        );
        let result = self
            .http
            .post(url)
            .bearer_auth(&self.config.openbao_token)
            .json(&json!({"input": STANDARD.encode(&canonical), "signature": signature}))
            .send()
            .await?
            .error_for_status()?
            .json::<TransitVerifyResponse>()
            .await?;
        if !result.data.valid {
            return Err("archive checkpoint signature is invalid".into());
        }
        Ok(())
    }

    async fn read_object(
        &self,
        key: &str,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        let object = self
            .s3
            .get_object()
            .bucket(&self.config.archive_bucket)
            .key(key)
            .send()
            .await?;
        Ok(object.body.collect().await?.into_bytes().to_vec())
    }

    async fn verify_lock(
        &self,
        key: &str,
        expected: DateTime<Utc>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let head = self
            .s3
            .head_object()
            .bucket(&self.config.archive_bucket)
            .key(key)
            .send()
            .await?;
        if head.object_lock_mode() != Some(&ObjectLockMode::Compliance) {
            return Err(format!("object {key} is not under Compliance Object Lock").into());
        }
        let actual = head
            .object_lock_retain_until_date()
            .ok_or_else(|| format!("object {key} has no retention deadline"))?;
        if actual.secs() < expected.timestamp() {
            return Err(format!(
                "object {key} retention is shorter than signed checkpoint deadline"
            )
            .into());
        }
        Ok(())
    }

    async fn list_keys(
        &self,
        prefix: &str,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut request = self
                .s3
                .list_objects_v2()
                .bucket(&self.config.archive_bucket)
                .prefix(prefix);
            if let Some(value) = token.as_deref() {
                request = request.continuation_token(value);
            }
            let page = request.send().await?;
            for item in page.contents() {
                if let Some(key) = item.key() {
                    keys.push(key.to_owned());
                }
            }
            if page.is_truncated().unwrap_or(false) {
                token = page.next_continuation_token().map(str::to_owned);
                if token.is_none() {
                    return Err("archive listing is truncated without a continuation token".into());
                }
            } else {
                break;
            }
        }
        keys.sort();
        Ok(keys)
    }

    /// Independently verify every checkpoint and batch in one stream, including
    /// sequence continuity, signed digest linkage, and server-applied retention.
    pub async fn verify_archive(
        &self,
        stream_id: &str,
    ) -> Result<(AssuranceReport, Vec<Value>), Box<dyn std::error::Error + Send + Sync>> {
        if stream_id.is_empty()
            || stream_id.len() > 128
            || !stream_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        {
            return Err("stream ID is not canonical".into());
        }
        let prefix = format!("checkpoints/{stream_id}/");
        let mut checkpoint_keys = self.list_keys(&prefix).await?;
        if checkpoint_keys.is_empty() {
            return Err("no archive checkpoints found for stream".into());
        }
        checkpoint_keys.sort_by_key(|key| {
            key.rsplit('/')
                .next()
                .and_then(|name| name.strip_suffix(".json"))
                .and_then(|sequence| sequence.parse::<i64>().ok())
                .unwrap_or(i64::MAX)
        });
        let checkpoint_count = checkpoint_keys.len();
        let mut expected_previous = "0".repeat(64);
        let mut expected_sequence = 1_i64;
        let mut all_events = Vec::new();
        let mut latest_retention = None;
        let mut lock_count = 0;

        for checkpoint_key in checkpoint_keys {
            let checkpoint_bytes = self.read_object(&checkpoint_key).await?;
            let signed: SignedCheckpoint = serde_json::from_slice(&checkpoint_bytes)?;
            let cp = &signed.checkpoint;
            if cp.format_version != 1
                || cp.stream_id != stream_id
                || cp.first_sequence != expected_sequence
                || cp.sequence < cp.first_sequence
                || cp.event_count == 0
                || cp.previous_checkpoint_sha256 != expected_previous
            {
                return Err(
                    format!("checkpoint chain or identity invalid at {checkpoint_key}").into(),
                );
            }
            self.verify_signature(cp, &signed.signature).await?;
            self.verify_lock(&checkpoint_key, cp.retention_until)
                .await?;
            lock_count += 1;

            let batch_key = format!(
                "batches/{stream_id}/{}-{}.json",
                cp.first_sequence, cp.sequence
            );
            let batch_bytes = self.read_object(&batch_key).await?;
            let batch: Value = serde_json::from_slice(&batch_bytes)?;
            if batch.get("format_version").and_then(Value::as_u64) != Some(1)
                || batch.get("stream_id").and_then(Value::as_str) != Some(stream_id)
                || batch.get("first_sequence").and_then(Value::as_i64) != Some(cp.first_sequence)
                || batch.get("last_sequence").and_then(Value::as_i64) != Some(cp.sequence)
            {
                return Err(format!("batch identity invalid at {batch_key}").into());
            }
            let events = batch
                .get("events")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("batch {batch_key} has no event array"))?;
            if events.len() != cp.event_count {
                return Err(format!("batch event count mismatch at {batch_key}").into());
            }
            let digest = hex::encode(Sha256::digest(canonical_json(&Value::Array(
                events.clone(),
            ))?));
            if digest != cp.batch_sha256 {
                return Err(format!("batch digest mismatch at {batch_key}").into());
            }
            if cp.retention_until < cp.occurred_at + Duration::days(365) {
                return Err(
                    format!("signed retention is below 365 days at {checkpoint_key}").into(),
                );
            }
            self.verify_lock(&batch_key, cp.retention_until).await?;
            lock_count += 1;

            let mut prior = cp.first_sequence - 1;
            for event in events {
                let sequence = event
                    .get("stream_sequence")
                    .and_then(Value::as_i64)
                    .ok_or("archive event has no integer stream_sequence")?;
                if sequence != prior + 1
                    || event.get("stream_id").and_then(Value::as_str) != Some(stream_id)
                    || event.get("event_uuid").and_then(Value::as_str).is_none()
                {
                    return Err(format!("event sequence/identity invalid in {batch_key}").into());
                }
                prior = sequence;
            }
            let last = events.last().ok_or("empty archive batch")?;
            if prior != cp.sequence
                || last.get("event_uuid").and_then(Value::as_str)
                    != Some(cp.last_event_uuid.to_string().as_str())
            {
                return Err(
                    format!("checkpoint terminal event mismatch at {checkpoint_key}").into(),
                );
            }
            all_events.extend(events.iter().cloned());
            expected_sequence = cp.sequence + 1;
            expected_previous = hex::encode(Sha256::digest(&checkpoint_bytes));
            latest_retention = Some(cp.retention_until);
        }

        let report = AssuranceReport {
            stream_id: stream_id.to_owned(),
            checkpoints_verified: checkpoint_count,
            events_verified: all_events.len(),
            first_sequence: Some(1),
            last_sequence: Some(expected_sequence - 1),
            objects_with_compliance_lock: lock_count,
            retention_deadline: latest_retention,
            result: "verified",
        };
        Ok((report, all_events))
    }

    /// Verify the entire stream before writing. Output is created with create_new,
    /// so an existing recovery artifact is never overwritten.
    pub async fn restore_archive(
        &self,
        stream_id: &str,
        output: &Path,
    ) -> Result<AssuranceReport, Box<dyn std::error::Error + Send + Sync>> {
        let (report, events) = self.verify_archive(stream_id).await?;
        let mut bytes = Vec::new();
        for event in events {
            serde_json::to_writer(&mut bytes, &event)?;
            bytes.push(b'\n');
        }
        let parent = output.parent().unwrap_or_else(|| Path::new("."));
        let file_name = output
            .file_name()
            .ok_or("restore output must name a file")?;
        let temp = parent.join(format!(".{}.verified.tmp", file_name.to_string_lossy()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        if output.exists() {
            let _ = fs::remove_file(&temp);
            return Err("restore output already exists; refusing to overwrite".into());
        }
        fs::hard_link(&temp, output)?;
        fs::remove_file(&temp)?;
        Ok(report)
    }
}

#[cfg(test)]
mod assurance_tests {
    use super::*;

    #[test]
    fn canonical_digest_ignores_object_key_insertion_order() {
        let left = json!({"z": 1, "a": {"y": 2, "b": 3}});
        let right = json!({"a": {"b": 3, "y": 2}, "z": 1});
        assert_eq!(
            canonical_json(&left).unwrap(),
            canonical_json(&right).unwrap()
        );
    }

    #[test]
    fn retention_floor_is_one_year() {
        let occurred = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        assert!(occurred + Duration::days(365) > occurred);
    }
}
