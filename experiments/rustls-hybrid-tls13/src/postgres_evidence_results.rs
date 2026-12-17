//! Tenant-bound persistence and retrieval for sanitized read-only evidence receipts.
use crate::read_only_evidence_worker::SanitizedEvidence;
use crate::evidence_envelope_encryption::{decrypt_evidence, encrypt_evidence, EncryptedEvidence, EvidenceAad, EvidenceDekProvider};
use sha2::Digest;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

#[derive(Clone)]
pub struct TrustedPostgresEvidenceResults {
    pool: PgPool,
    expected_database_login: String,
    expected_tenant_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceResultBinding {
    pub result_id: Uuid,
    pub intent_id: Uuid,
    pub run_id: Uuid,
    pub grant_id: Uuid,
    pub fencing_token: i64,
    pub action_digest: [u8; 32],
    pub resource_path: String,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceResultCursor {
    pub tenant_id: String,
    pub run_id: Uuid,
    pub recorded_at: chrono::DateTime<chrono::Utc>,
    pub result_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceResultPage {
    pub records: Vec<EvidenceResultRecord>,
    pub next_cursor: Option<EvidenceResultCursor>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceResultRecord {
    pub result_id: Uuid, pub intent_id: Uuid, pub run_id: Uuid, pub grant_id: Uuid,
    pub fencing_token: i64, pub action_digest: Vec<u8>, pub resource_path: String,
    pub source_sha256: Vec<u8>, pub sanitized_sha256: Vec<u8>,
    pub original_bytes: i32, pub sanitized_bytes: i32, pub redaction_count: i32,
    pub sanitized_payload: Option<String>, pub payload_storage: String,
    pub ciphertext: Option<Vec<u8>>, pub ciphertext_sha256: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>, pub wrapped_dek: Option<Vec<u8>>,
    pub encryption_key_id: Option<Uuid>, pub encryption_key_version: Option<i32>,
    pub recorded_by: String,
    pub recorded_at: chrono::DateTime<chrono::Utc>,
}

impl TrustedPostgresEvidenceResults {
    pub fn new(pool: PgPool, expected_database_login: String, expected_tenant_id: String) -> Result<Self, String> {
        if expected_database_login.trim().is_empty() || expected_tenant_id.trim().is_empty() {
            return Err("evidence repository identity binding must be non-empty".into());
        }
        Ok(Self { pool, expected_database_login, expected_tenant_id })
    }

    async fn begin_verified(&self) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL ROLE snarg_tenant_runtime").execute(&mut *tx).await?;
        sqlx::query("SET LOCAL statement_timeout = '2000ms'").execute(&mut *tx).await?;
        let (login, tenant): (String, Option<String>) = sqlx::query_as(
            "SELECT session_user::text, aegis_authority.current_tenant_id()"
        ).fetch_one(&mut *tx).await?;
        if login != self.expected_database_login || tenant.as_deref() != Some(self.expected_tenant_id.as_str()) {
            return Err(sqlx::Error::Protocol("PostgreSQL session identity does not match evidence repository tenant binding".into()));
        }
        Ok(tx)
    }

    /// Legacy M12 plaintext writer retained for pre-cutover compatibility tests only.\n    /// Migration 0023 rejects new rows written through this method.
    pub async fn persist(&self, binding: &EvidenceResultBinding, evidence: &SanitizedEvidence) -> Result<(), sqlx::Error> {
        if binding.fencing_token <= 0 || binding.resource_path.trim().is_empty()
            || binding.idempotency_key.trim().is_empty() || evidence.original_bytes > 262_144
            || evidence.redacted_bytes > 262_144 || evidence.sanitized_text.len() != evidence.redacted_bytes
            || evidence.redaction_count > 100_000 {
            return Err(sqlx::Error::Protocol("evidence receipt exceeds validated bounds".into()));
        }
        let digest: [u8; 32] = sha2::Sha256::digest(evidence.sanitized_text.as_bytes()).into();
        let mut tx = self.begin_verified().await?;
        sqlx::query(
            "INSERT INTO aegis_authority.orchestration_evidence_results
             (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
              resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
              redaction_count,sanitized_payload,idempotency_key)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)"
        )
        .bind(&self.expected_tenant_id).bind(binding.result_id).bind(binding.intent_id)
        .bind(binding.run_id).bind(binding.grant_id).bind(binding.fencing_token)
        .bind(binding.action_digest.to_vec()).bind(&binding.resource_path)
        .bind(evidence.content_sha256.to_vec()).bind(digest.to_vec())
        .bind(i32::try_from(evidence.original_bytes).map_err(|_| sqlx::Error::Protocol("original byte count overflow".into()))?)
        .bind(i32::try_from(evidence.redacted_bytes).map_err(|_| sqlx::Error::Protocol("sanitized byte count overflow".into()))?)
        .bind(i32::try_from(evidence.redaction_count).map_err(|_| sqlx::Error::Protocol("redaction count overflow".into()))?)
        .bind(&evidence.sanitized_text).bind(&binding.idempotency_key)
        .execute(&mut *tx).await?;
        tx.commit().await
    }

    /// Encrypt sanitized evidence with a tenant-bound DEK and persist ciphertext only.
    /// The caller supplies a provider backed by the tenant's configured external KMS.
    pub async fn persist_encrypted(
        &self,
        binding: &EvidenceResultBinding,
        evidence: &SanitizedEvidence,
        provider: &impl EvidenceDekProvider,
        key_id: Uuid,
        key_version: u32,
    ) -> Result<(), sqlx::Error> {
        if binding.fencing_token <= 0 || binding.resource_path.trim().is_empty()
            || binding.idempotency_key.trim().is_empty() || evidence.original_bytes > 262_144
            || evidence.redacted_bytes > 262_144 || evidence.sanitized_text.len() != evidence.redacted_bytes
            || evidence.redaction_count > 100_000 || key_version == 0 {
            return Err(sqlx::Error::Protocol("encrypted evidence receipt exceeds validated bounds".into()));
        }
        let aad = EvidenceAad {
            tenant_id: self.expected_tenant_id.clone(),
            result_id: binding.result_id,
            run_id: binding.run_id,
            grant_id: binding.grant_id,
            resource_path: binding.resource_path.clone(),
            key_id,
            key_version,
        };
        let encrypted = encrypt_evidence(provider, &aad, evidence.sanitized_text.as_bytes())
            .map_err(sqlx::Error::Protocol)?;
        let cipher_digest: [u8; 32] = sha2::Sha256::digest(&encrypted.ciphertext).into();
        let plain_digest: [u8; 32] = sha2::Sha256::digest(evidence.sanitized_text.as_bytes()).into();
        let mut tx = self.begin_verified().await?;
        sqlx::query(
            "INSERT INTO aegis_authority.orchestration_evidence_results
             (tenant_id,result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
              resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
              redaction_count,sanitized_payload,idempotency_key,payload_storage,ciphertext,
              ciphertext_sha256,nonce,wrapped_dek,encryption_key_id,encryption_key_version)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NULL,$14,
                     'envelope_v1',$15,$16,$17,$18,$19,$20)"
        )
        .bind(&self.expected_tenant_id).bind(binding.result_id).bind(binding.intent_id)
        .bind(binding.run_id).bind(binding.grant_id).bind(binding.fencing_token)
        .bind(binding.action_digest.to_vec()).bind(&binding.resource_path)
        .bind(evidence.content_sha256.to_vec()).bind(plain_digest.to_vec())
        .bind(i32::try_from(evidence.original_bytes).map_err(|_| sqlx::Error::Protocol("original byte count overflow".into()))?)
        .bind(i32::try_from(evidence.redacted_bytes).map_err(|_| sqlx::Error::Protocol("sanitized byte count overflow".into()))?)
        .bind(i32::try_from(evidence.redaction_count).map_err(|_| sqlx::Error::Protocol("redaction count overflow".into()))?)
        .bind(&binding.idempotency_key).bind(&encrypted.ciphertext).bind(cipher_digest.to_vec())
        .bind(encrypted.nonce.to_vec()).bind(&encrypted.wrapped_dek)
        .bind(encrypted.key_id).bind(i32::try_from(encrypted.key_version)
            .map_err(|_| sqlx::Error::Protocol("encryption key version overflow".into()))?)
        .execute(&mut *tx).await?;
        tx.commit().await
    }

    /// Decrypt one retrieved envelope after tenant-bound retrieval and authenticated context reconstruction.
    pub fn decrypt_record(
        &self,
        provider: &impl EvidenceDekProvider,
        record: &EvidenceResultRecord,
    ) -> Result<Vec<u8>, String> {
        if record.payload_storage != "envelope_v1" {
            return Err("legacy plaintext evidence must use its explicit legacy handling path".into());
        }
        let key_id = record.encryption_key_id.ok_or("encrypted evidence is missing key id")?;
        let key_version = u32::try_from(record.encryption_key_version.ok_or("encrypted evidence is missing key version")?)
            .map_err(|_| "invalid evidence key version")?;
        let nonce: [u8; 12] = record.nonce.as_deref().ok_or("encrypted evidence is missing nonce")?
            .try_into().map_err(|_| "invalid evidence nonce length")?;
        let aad = EvidenceAad {
            tenant_id: self.expected_tenant_id.clone(),
            result_id: record.result_id,
            run_id: record.run_id,
            grant_id: record.grant_id,
            resource_path: record.resource_path.clone(),
            key_id,
            key_version,
        };
        let ciphertext = record.ciphertext.clone().ok_or("encrypted evidence is missing ciphertext")?;
        let stored_ciphertext_digest = record.ciphertext_sha256.as_deref()
            .ok_or("encrypted evidence is missing ciphertext digest")?;
        let actual_ciphertext_digest: [u8; 32] = sha2::Sha256::digest(&ciphertext).into();
        if stored_ciphertext_digest != actual_ciphertext_digest.as_slice() {
            return Err("encrypted evidence ciphertext digest mismatch".into());
        }
        let encrypted = EncryptedEvidence {
            algorithm: "AES-256-GCM+KMS-WRAP-v1",
            nonce,
            ciphertext,
            wrapped_dek: record.wrapped_dek.clone().ok_or("encrypted evidence is missing wrapped DEK")?,
            key_id,
            key_version,
        };
        let plaintext = decrypt_evidence(provider, &aad, &encrypted)?;
        let digest: [u8; 32] = sha2::Sha256::digest(&plaintext).into();
        if record.sanitized_sha256.as_slice() != digest.as_slice() {
            return Err("decrypted evidence plaintext digest mismatch".into());
        }
        Ok(plaintext)
    }

    /// Backwards-compatible bounded listing; prefer the cursor API for new callers.
    pub async fn list_for_run(&self, run_id: Uuid, limit: i64) -> Result<Vec<EvidenceResultRecord>, sqlx::Error> {
        Ok(self.list_for_run_page(run_id, None, limit).await?.records)
    }

    /// Tenant-authorized keyset page ordered by the stable (recorded_at, result_id) tuple.
    /// Forced RLS and the authenticated PostgreSQL LOGIN remain authoritative.
    pub async fn list_for_run_page(&self, run_id: Uuid, after: Option<EvidenceResultCursor>, limit: i64)
        -> Result<EvidenceResultPage, sqlx::Error> {
        if !(1..=100).contains(&limit) {
            return Err(sqlx::Error::Protocol("evidence result page size must be between 1 and 100".into()));
        }
        if after.as_ref().is_some_and(|cursor| cursor.tenant_id != self.expected_tenant_id || cursor.run_id != run_id) {
            return Err(sqlx::Error::Protocol("evidence cursor is bound to a different tenant or run".into()));
        }
        let mut tx = self.begin_verified().await?;
        let rows = sqlx::query(
            "SELECT result_id,intent_id,run_id,grant_id,fencing_token,action_digest,
                    resource_path,source_sha256,sanitized_sha256,original_bytes,sanitized_bytes,
                    redaction_count,sanitized_payload,payload_storage,ciphertext,ciphertext_sha256,
                    nonce,wrapped_dek,encryption_key_id,encryption_key_version,
                    recorded_by::text AS recorded_by,recorded_at
               FROM aegis_authority.orchestration_evidence_results
              WHERE tenant_id=$1 AND run_id=$2
                AND ($3::timestamptz IS NULL OR (recorded_at,result_id)>($3,$4))
              ORDER BY recorded_at,result_id LIMIT $5"
        ).bind(&self.expected_tenant_id).bind(run_id)
         .bind(after.as_ref().map(|cursor| cursor.recorded_at))
         .bind(after.as_ref().map(|cursor| cursor.result_id))
         .bind(limit + 1).fetch_all(&mut *tx).await?;
        let has_more = rows.len() > limit as usize;
        let mut rows = rows;
        if has_more { rows.truncate(limit as usize); }
        let next_cursor = if has_more {
            rows.last().map(|row| EvidenceResultCursor {
                tenant_id: self.expected_tenant_id.clone(), run_id,
                recorded_at: row.get("recorded_at"), result_id: row.get("result_id"),
            })
        } else { None };
        let records = rows.into_iter().map(|row| EvidenceResultRecord {
            result_id: row.get("result_id"), intent_id: row.get("intent_id"), run_id: row.get("run_id"),
            grant_id: row.get("grant_id"), fencing_token: row.get("fencing_token"),
            action_digest: row.get("action_digest"), resource_path: row.get("resource_path"),
            source_sha256: row.get("source_sha256"), sanitized_sha256: row.get("sanitized_sha256"),
            original_bytes: row.get("original_bytes"), sanitized_bytes: row.get("sanitized_bytes"),
            redaction_count: row.get("redaction_count"), sanitized_payload: row.get("sanitized_payload"),
            payload_storage: row.get("payload_storage"), ciphertext: row.get("ciphertext"),
            ciphertext_sha256: row.get("ciphertext_sha256"), nonce: row.get("nonce"),
            wrapped_dek: row.get("wrapped_dek"), encryption_key_id: row.get("encryption_key_id"),
            encryption_key_version: row.get("encryption_key_version"),
            recorded_by: row.get("recorded_by"), recorded_at: row.get("recorded_at"),
        }).collect();
        tx.commit().await?;
        Ok(EvidenceResultPage { records, next_cursor })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read_only_evidence_worker::SanitizedEvidence;
    use crate::evidence_envelope_encryption::EvidenceDekProvider;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::{env, str::FromStr};

    // Test-only provider: production deployments must inject a real KMS adapter.
    struct TestDekProvider;
    impl EvidenceDekProvider for TestDekProvider {
        fn wrap_dek(&self, _: &EvidenceAad, dek: &[u8; 32]) -> Result<Vec<u8>, String> {
            Ok(dek.to_vec())
        }
        fn unwrap_dek(&self, _: &EvidenceAad, wrapped: &[u8]) -> Result<[u8; 32], String> {
            wrapped.try_into().map_err(|_| "invalid test wrapped DEK".into())
        }
    }

    #[tokio::test]
    async fn rejects_empty_identity_and_invalid_page_sizes() {
        let pool = PgPool::connect_lazy("postgres://unused:unused@localhost/unused").unwrap();
        assert!(TrustedPostgresEvidenceResults::new(pool.clone(), " ".into(), "tenant-a".into()).is_err());
        let repo = TrustedPostgresEvidenceResults::new(pool, "worker".into(), "tenant-a".into()).unwrap();
        assert_eq!(repo.expected_tenant_id, "tenant-a");
        let run_id = Uuid::nil();
        assert!(repo.list_for_run_page(run_id, None, 0).await.is_err());
        assert!(repo.list_for_run_page(run_id, None, 101).await.is_err());
        let foreign_cursor = EvidenceResultCursor { tenant_id: "tenant-b".into(), run_id, recorded_at: chrono::Utc::now(), result_id: Uuid::nil() };
        assert!(repo.list_for_run_page(run_id, Some(foreign_cursor), 10).await.is_err());
    }

    #[tokio::test]
    #[ignore = "requires the live M12 PostgreSQL authorization fixture"]
    async fn persists_and_retrieves_sanitized_evidence_for_authorized_run() {
        let url = env::var("DATABASE_URL").expect("disposable PostgreSQL DATABASE_URL");
        let options = PgConnectOptions::from_str(&url).unwrap()
            .username("snarg_test_tenant_a_worker").password("snarg_test_worker_only");
        let pool = PgPoolOptions::new().max_connections(1).connect_with(options).await.unwrap();
        let repo = TrustedPostgresEvidenceResults::new(
            pool, "snarg_test_tenant_a_worker".into(), "tenant-a".into()
        ).unwrap();
        let binding = EvidenceResultBinding {
            result_id: Uuid::parse_str("00000000-0000-4000-8000-000000000a21").unwrap(),
            intent_id: Uuid::parse_str("00000000-0000-4000-8000-000000000902").unwrap(),
            run_id: Uuid::parse_str("00000000-0000-4000-8000-000000000701").unwrap(),
            grant_id: Uuid::parse_str("00000000-0000-4000-8000-000000000901").unwrap(),
            fencing_token: 1, action_digest: [0xab; 32],
            resource_path: "artifact:123/evidence.txt".into(),
            idempotency_key: "tenant-a:adapter-evidence-result".into(),
        };
        let raw = b"status=ok\nAuthorization: Bearer super-secret-token\napi_key=sk-live-example\nsecret=private-secret\ntoken=token-value\npassword=pw-value\n";
        let evidence = crate::read_only_evidence_worker::sanitize_evidence(
            raw, &crate::read_only_evidence_worker::EvidenceReadPolicy::default()
        ).expect("sanitize raw evidence before persistence");
        assert_eq!(evidence.redaction_count, 5);
        assert!(!evidence.sanitized_text.contains("super-secret-token"));
        assert!(!evidence.sanitized_text.contains("sk-live-example"));
        for secret in ["private-secret", "token-value", "pw-value"] {
            assert!(!evidence.sanitized_text.contains(secret));
        }
        let provider = TestDekProvider;
        let key_id = Uuid::parse_str("00000000-0000-4000-8000-000000000c01").unwrap();
        repo.persist_encrypted(&binding, &evidence, &provider, key_id, 1).await
            .expect("persist authorized ciphertext-only evidence receipt");
        let mut second_binding = binding.clone();
        second_binding.result_id = Uuid::parse_str("00000000-0000-4000-8000-000000000a22").unwrap();
        second_binding.idempotency_key = "tenant-a:adapter-evidence-result-second".into();
        repo.persist_encrypted(&second_binding, &evidence, &provider, key_id, 1).await
            .expect("persist second authorized ciphertext-only receipt");
        // The SQL contract has already inserted two valid receipts for this run.
        // Page at two rows to cover the complete four-receipt fixture.
        let first_page = repo.list_for_run_page(binding.run_id, None, 2).await.expect("retrieve first tenant-scoped page");
        assert_eq!(first_page.records.len(), 2);
        let cursor = first_page.next_cursor.expect("fixture has a third receipt requiring continuation");
        let second_page = repo.list_for_run_page(binding.run_id, Some(cursor), 2).await.expect("retrieve continuation page");
        assert_eq!(second_page.records.len(), 2);
        assert!(second_page.records.iter().any(|row| row.result_id == second_binding.result_id), "second adapter receipt is on the continuation page");
        assert!(second_page.next_cursor.is_none(), "last page has no continuation");
        let record = first_page.records.iter().chain(second_page.records.iter())
            .find(|row| row.result_id == binding.result_id).expect("first adapter receipt is present across both pages");
        assert!(record.sanitized_payload.is_none(), "encrypted receipts must not persist plaintext");
        assert_eq!(record.payload_storage, "envelope_v1");
        let decrypted = repo.decrypt_record(&provider, record).expect("authenticate and decrypt evidence");
        assert_eq!(decrypted, evidence.sanitized_text.as_bytes());
        let ciphertext = record.ciphertext.as_ref().expect("ciphertext is persisted");
        for secret in ["super-secret-token", "sk-live-example", "private-secret", "token-value", "pw-value"] {
            assert!(!String::from_utf8_lossy(ciphertext).contains(secret));
        }
        assert_eq!(record.source_sha256, evidence.content_sha256.to_vec());
        assert_eq!(record.original_bytes, evidence.original_bytes as i32);
        assert_eq!(record.redaction_count, 5);
        assert_eq!(record.sanitized_bytes, evidence.redacted_bytes as i32);
    }
}
