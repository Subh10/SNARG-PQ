//! Live PostgreSQL authorization for the confined local evidence reader.
//!
//! This adapter checks authenticated session identity and the complete M7-M10
//! authority chain on every reader authorization callback. It performs no
//! connector dispatch, network I/O, or external side effect.

use crate::confined_evidence_reader::ReadAuthorization;
use sqlx::PgPool;
use std::{future::Future, pin::Pin};
use uuid::Uuid;

/// Authorization is pinned to one tenant LOGIN, run, grant, fencing token,
/// proposal digest, and connector-relative resource path.
#[derive(Clone)]
pub struct TrustedPostgresReadAuthorization {
    pool: PgPool,
    expected_database_login: String,
    expected_tenant_id: String,
    run_id: Uuid,
    grant_id: Uuid,
    fencing_token: i64,
    action_digest: [u8; 32],
    resource_path: String,
}

impl TrustedPostgresReadAuthorization {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: PgPool,
        expected_database_login: String,
        expected_tenant_id: String,
        run_id: Uuid,
        grant_id: Uuid,
        fencing_token: i64,
        action_digest: [u8; 32],
        resource_path: String,
    ) -> Result<Self, String> {
        if expected_database_login.trim().is_empty()
            || expected_tenant_id.trim().is_empty()
            || resource_path.trim().is_empty()
            || fencing_token <= 0
        {
            return Err("read authorization binding contains an empty or invalid value".into());
        }
        Ok(Self {
            pool,
            expected_database_login,
            expected_tenant_id,
            run_id,
            grant_id,
            fencing_token,
            action_digest,
            resource_path,
        })
    }

    async fn check(&self) -> Result<(), String> {
        let mut tx = self.pool.begin().await
            .map_err(|e| format!("begin trusted read authorization transaction: {e}"))?;
        sqlx::query("SET LOCAL ROLE snarg_tenant_runtime")
            .execute(&mut *tx).await
            .map_err(|e| format!("set tenant runtime role: {e}"))?;
        // Keep each authorization re-check bounded; failure is fail-closed.
        sqlx::query("SET LOCAL statement_timeout = '2000ms'")
            .execute(&mut *tx).await
            .map_err(|e| format!("set authorization statement timeout: {e}"))?;

        let (database_login, tenant_id): (String, Option<String>) = sqlx::query_as(
            "SELECT session_user::text, aegis_authority.current_tenant_id()"
        )
        .fetch_one(&mut *tx).await
        .map_err(|e| format!("resolve authenticated PostgreSQL identity: {e}"))?;

        if database_login != self.expected_database_login
            || tenant_id.as_deref() != Some(self.expected_tenant_id.as_str())
        {
            return Err("PostgreSQL session identity does not match the pinned tenant LOGIN".into());
        }

        let authorized: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS (
              SELECT 1
                FROM aegis_authority.orchestration_run_requests r
                JOIN aegis_authority.orchestration_workflows w
                  ON w.tenant_id=r.tenant_id
                 AND w.workflow_id=r.workflow_id
                 AND w.workflow_version=r.workflow_version
                JOIN aegis_authority.orchestration_approval_decisions d
                  ON d.tenant_id=r.tenant_id AND d.approval_id=r.approval_id
                JOIN aegis_authority.orchestration_approval_requests ar
                  ON ar.tenant_id=d.tenant_id AND ar.approval_id=d.approval_id
                JOIN aegis_authority.orchestration_preflight_checks p
                  ON p.tenant_id=r.tenant_id AND p.run_id=r.run_id
                JOIN aegis_authority.orchestration_connector_grants g
                  ON g.tenant_id=r.tenant_id
                 AND g.workflow_id=r.workflow_id
                 AND g.workflow_version=r.workflow_version
                 AND g.step_id=r.step_id
                JOIN aegis_authority.orchestration_dispatch_intents i
                  ON i.tenant_id=r.tenant_id AND i.run_id=r.run_id
                 AND i.grant_id=g.grant_id
                 AND i.workflow_id=r.workflow_id
                 AND i.workflow_version=r.workflow_version
                 AND i.step_id=r.step_id
               WHERE r.tenant_id=$1
                 AND r.run_id=$2
                 AND g.grant_id=$3
                 AND r.status='leased'
                 AND r.lease_owner=session_user
                 AND r.lease_expires_at > clock_timestamp()
                 AND r.fencing_token=$4
                 AND r.action_digest=$5
                 AND w.status='active'
                 AND w.workflow->>'dry_run'='true'
                 AND w.workflow->>'execution_enabled'='false'
                 AND d.decision='approved'
                 AND ar.workflow_id=r.workflow_id
                 AND ar.workflow_version=r.workflow_version
                 AND ar.step_id=r.step_id
                 AND p.workflow_id=r.workflow_id
                 AND p.workflow_version=r.workflow_version
                 AND p.approval_id=r.approval_id
                 AND p.step_id=r.step_id
                 AND p.lease_owner=session_user
                 AND p.fencing_token=r.fencing_token
                 AND p.action_digest=r.action_digest
                 AND g.connector_id='local_evidence_reader'
                 AND g.authorized_database_login=session_user
                 AND g.expires_at > clock_timestamp()
                 AND g.scope->>'access'='read_only'
                 AND g.scope->>'external_side_effects'='false'
                 AND COALESCE(g.scope->>'resource_prefix','') <> ''
                 AND left($6, length(g.scope->>'resource_prefix'))=g.scope->>'resource_prefix'
                 AND (
                   right(g.scope->>'resource_prefix', 1)='/'
                   OR length($6)=length(g.scope->>'resource_prefix')
                   OR substring($6 from length(g.scope->>'resource_prefix')+1 for 1)='/'
                 )
                 AND i.connector_id='local_evidence_reader'
                 AND i.authorized_database_login=session_user
                 AND i.fencing_token=r.fencing_token
                 AND i.action_digest=r.action_digest
                 AND i.intent_kind='read_only_evidence_request'
                 AND NOT EXISTS (
                   SELECT 1
                     FROM aegis_authority.orchestration_connector_revocations rev
                    WHERE rev.tenant_id=g.tenant_id AND rev.grant_id=g.grant_id
                 )
                 AND EXISTS (
                   SELECT 1
                     FROM jsonb_array_elements(w.workflow->'steps') step
                    WHERE step->>'id'=r.step_id
                      AND step->>'connector'='local_evidence_reader'
                      AND step->>'action'='collect_additional_evidence'
                      AND step->>'requires_human_approval'='true'
                 )
            )
            "#
        )
        .bind(&self.expected_tenant_id)
        .bind(self.run_id)
        .bind(self.grant_id)
        .bind(self.fencing_token)
        .bind(self.action_digest.to_vec())
        .bind(&self.resource_path)
        .fetch_one(&mut *tx).await
        .map_err(|e| format!("revalidate trusted read authorization: {e}"))?;

        tx.commit().await
            .map_err(|e| format!("commit trusted read authorization check: {e}"))?;
        if authorized {
            Ok(())
        } else {
            Err("read denied: lease, approval, preflight, grant, scope, or revocation check failed".into())
        }
    }
}

impl ReadAuthorization for TrustedPostgresReadAuthorization {
    fn revalidate_before_access<'a>(
        &'a self,
        resource_path: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if resource_path != self.resource_path {
                return Err("read denied: requested resource differs from the authorized resource".into());
            }
            self.check().await
        })
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        confined_evidence_reader::ConfinedEvidenceReader,
        read_only_evidence_worker::EvidenceReadPolicy,
    };
    use sqlx::{postgres::{PgConnectOptions, PgPoolOptions}, ConnectOptions};
    use std::{env, fs, path::PathBuf, str::FromStr, sync::atomic::{AtomicUsize, Ordering}};

    static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

    #[tokio::test]
    async fn live_postgres_authorization_tracks_connector_grant_revocation() {
        let database_url = env::var("DATABASE_URL")
            .expect("DATABASE_URL must point to the disposable PostgreSQL contract database");
        let options = PgConnectOptions::from_str(&database_url)
            .expect("parse DATABASE_URL")
            .username("snarg_test_tenant_a_worker")
            .password("snarg_test_worker_only")
            .log_statements(log::LevelFilter::Off);
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("connect using the dedicated tenant worker LOGIN");

        let resource = "artifact:123/evidence.txt".to_owned();
        let root: PathBuf = env::temp_dir().join(format!(
            "snarg-postgres-read-auth-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("artifact:123")).expect("create confined fixture");
        fs::write(
            root.join(&resource),
            "service=healthy\\napi_key=must-not-escape\\n",
        )
        .expect("write evidence fixture");

        let reader = ConfinedEvidenceReader::open(&root, EvidenceReadPolicy::default())
            .expect("open confined evidence root");
        let authorization = TrustedPostgresReadAuthorization::new(
            pool,
            "snarg_test_tenant_a_worker".into(),
            "tenant-a".into(),
            Uuid::parse_str("00000000-0000-4000-8000-000000000701").unwrap(),
            Uuid::parse_str("00000000-0000-4000-8000-000000000901").unwrap(),
            1,
            [0xab; 32],
            resource.clone(),
        )
        .expect("construct exact read authorization binding");

        let result = reader.read(&resource, &authorization).await;
        let expect_revoked = env::var("SNARG_EXPECT_READ_AUTH")
            .map(|value| value == "deny")
            .unwrap_or(false);
        if expect_revoked {
            assert!(result.is_err(), "revoked connector grant unexpectedly authorized a read");
        } else {
            let evidence = result.expect("active read-only grant should authorize evidence access");
            assert!(evidence.sanitized_text.contains("service=healthy"));
            assert!(!evidence.sanitized_text.contains("must-not-escape"));
            assert_eq!(evidence.redaction_count, 1);
        }

        fs::remove_dir_all(root).expect("remove confined fixture");
    }
}
