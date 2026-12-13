//! Authorized tenant-scoped lifecycle operations for workload trust registry entities.
//!
//! These APIs are an experimental reference boundary, not production PKI control.
//! Contexts must be constructed by trusted in-crate authentication/authorization code;
//! never derive them from request fields, model output, or untrusted job metadata.

use std::collections::BTreeSet;

use sqlx::{PgPool, Postgres, Transaction};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WorkloadLifecycleAction {
    Activate,
    Disable,
    Revoke,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntityKind {
    Issuer,
    Workload,
    Certificate,
}

impl EntityKind {
    fn table(self) -> &'static str {
        match self {
            Self::Issuer => "workload_trust_issuers",
            Self::Workload => "workload_identities",
            Self::Certificate => "workload_certificates",
        }
    }

    fn id_column(self) -> &'static str {
        match self {
            Self::Issuer => "issuer_id",
            Self::Workload => "workload_id",
            Self::Certificate => "certificate_id",
        }
    }

    fn audit_event(self, action: WorkloadLifecycleAction) -> &'static str {
        match (self, action) {
            (Self::Issuer, WorkloadLifecycleAction::Activate) => "issuer_activated",
            (Self::Issuer, WorkloadLifecycleAction::Disable) => "issuer_disabled",
            (Self::Issuer, WorkloadLifecycleAction::Revoke) => "issuer_revoked",
            (Self::Workload, WorkloadLifecycleAction::Activate) => "workload_activated",
            (Self::Workload, WorkloadLifecycleAction::Disable) => "workload_disabled",
            (Self::Workload, WorkloadLifecycleAction::Revoke) => "workload_revoked",
            (Self::Certificate, WorkloadLifecycleAction::Activate) => "certificate_activated",
            (Self::Certificate, WorkloadLifecycleAction::Disable) => "certificate_disabled",
            (Self::Certificate, WorkloadLifecycleAction::Revoke) => "certificate_revoked",
        }
    }

    fn audit_target_column(self) -> &'static str {
        match self {
            Self::Issuer => "issuer_id",
            Self::Workload => "workload_id",
            Self::Certificate => "certificate_id",
        }
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedWorkloadLifecycleContext {
    tenant_id: String,
    actor_subject_id: String,
    allowed_actions: BTreeSet<WorkloadLifecycleAction>,
}

impl VerifiedWorkloadLifecycleContext {
    /// Trusted server-side authorization code is the only constructor.
    pub(crate) fn from_verified_server_context(
        tenant_id: String,
        actor_subject_id: String,
        allowed_actions: impl IntoIterator<Item = WorkloadLifecycleAction>,
    ) -> Result<Self, WorkloadLifecycleError> {
        if tenant_id.trim().is_empty() || actor_subject_id.trim().is_empty() {
            return Err(WorkloadLifecycleError::InvalidTrustedContext);
        }
        Ok(Self {
            tenant_id,
            actor_subject_id,
            allowed_actions: allowed_actions.into_iter().collect(),
        })
    }

    fn authorize(&self, action: WorkloadLifecycleAction) -> Result<(), WorkloadLifecycleError> {
        if self.allowed_actions.contains(&action) {
            Ok(())
        } else {
            Err(WorkloadLifecycleError::NotAuthorized)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkloadLifecycleResult {
    pub entity_id: String,
    pub status: String,
    pub row_version: i64,
    pub tenant_id: String,
}

#[derive(Debug)]
pub enum WorkloadLifecycleError {
    InvalidTrustedContext,
    NotAuthorized,
    InvalidInput,
    StaleOrInvalidTransition,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for WorkloadLifecycleError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

pub struct PostgresWorkloadLifecycleRepository {
    pool: PgPool,
}

impl PostgresWorkloadLifecycleRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn activate_issuer(
        &self, context: &VerifiedWorkloadLifecycleContext, id: &str,
        expected_row_version: i64, reason: &str, correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        self.transition(context, EntityKind::Issuer, WorkloadLifecycleAction::Activate,
            id, expected_row_version, reason, correlation).await
    }

    pub async fn disable_issuer(
        &self, context: &VerifiedWorkloadLifecycleContext, id: &str,
        expected_row_version: i64, reason: &str, correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        self.transition(context, EntityKind::Issuer, WorkloadLifecycleAction::Disable,
            id, expected_row_version, reason, correlation).await
    }

    pub async fn revoke_issuer(
        &self, context: &VerifiedWorkloadLifecycleContext, id: &str,
        expected_row_version: i64, reason: &str, correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        self.transition(context, EntityKind::Issuer, WorkloadLifecycleAction::Revoke,
            id, expected_row_version, reason, correlation).await
    }

    pub async fn activate_workload(
        &self, context: &VerifiedWorkloadLifecycleContext, id: &str,
        expected_row_version: i64, reason: &str, correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        self.transition(context, EntityKind::Workload, WorkloadLifecycleAction::Activate,
            id, expected_row_version, reason, correlation).await
    }

    pub async fn disable_workload(
        &self, context: &VerifiedWorkloadLifecycleContext, id: &str,
        expected_row_version: i64, reason: &str, correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        self.transition(context, EntityKind::Workload, WorkloadLifecycleAction::Disable,
            id, expected_row_version, reason, correlation).await
    }

    pub async fn revoke_workload(
        &self, context: &VerifiedWorkloadLifecycleContext, id: &str,
        expected_row_version: i64, reason: &str, correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        self.transition(context, EntityKind::Workload, WorkloadLifecycleAction::Revoke,
            id, expected_row_version, reason, correlation).await
    }

    pub async fn activate_certificate(
        &self, context: &VerifiedWorkloadLifecycleContext, id: &str,
        expected_row_version: i64, reason: &str, correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        self.transition(context, EntityKind::Certificate, WorkloadLifecycleAction::Activate,
            id, expected_row_version, reason, correlation).await
    }

    pub async fn disable_certificate(
        &self, context: &VerifiedWorkloadLifecycleContext, id: &str,
        expected_row_version: i64, reason: &str, correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        self.transition(context, EntityKind::Certificate, WorkloadLifecycleAction::Disable,
            id, expected_row_version, reason, correlation).await
    }

    pub async fn revoke_certificate(
        &self, context: &VerifiedWorkloadLifecycleContext, id: &str,
        expected_row_version: i64, reason: &str, correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        self.transition(context, EntityKind::Certificate, WorkloadLifecycleAction::Revoke,
            id, expected_row_version, reason, correlation).await
    }

    async fn transition(
        &self,
        context: &VerifiedWorkloadLifecycleContext,
        entity: EntityKind,
        action: WorkloadLifecycleAction,
        id: &str,
        expected_row_version: i64,
        reason: &str,
        correlation: &str,
    ) -> Result<WorkloadLifecycleResult, WorkloadLifecycleError> {
        context.authorize(action)?;
        if id.trim().is_empty() || id.len() > 200
            || expected_row_version <= 0
            || reason.trim().is_empty() || reason.len() > 200
            || correlation.trim().is_empty() || correlation.len() > 200
        {
            return Err(WorkloadLifecycleError::InvalidInput);
        }

        let (target, predicate, timestamp_column) = match (entity, action) {
            (EntityKind::Certificate, WorkloadLifecycleAction::Activate) =>
                ("active", "status = 'pending' AND certificate_not_before <= clock_timestamp() AND certificate_not_after > clock_timestamp() AND registration_not_before <= clock_timestamp() AND registration_not_after > clock_timestamp() AND EXISTS (SELECT 1 FROM aegis_authority.workload_trust_issuers i JOIN aegis_authority.workload_identities w ON w.tenant_id = i.tenant_id AND w.environment = i.environment WHERE i.tenant_id = workload_certificates.tenant_id AND i.issuer_id = workload_certificates.issuer_id AND i.environment = workload_certificates.environment AND i.status = 'active' AND i.not_before <= clock_timestamp() AND i.not_after > clock_timestamp() AND w.workload_id = workload_certificates.workload_id AND w.status = 'active')", Some("activated_at")),
            (EntityKind::Issuer, WorkloadLifecycleAction::Activate) =>
                ("active", "status = 'pending' AND not_before <= clock_timestamp() AND not_after > clock_timestamp()", None),
            (_, WorkloadLifecycleAction::Activate) => ("active", "status = 'pending'", None),
            (EntityKind::Issuer, WorkloadLifecycleAction::Disable) => ("disabled", "status = 'active'", None),
            (EntityKind::Issuer, WorkloadLifecycleAction::Revoke) => ("revoked", "status IN ('active', 'disabled')", None),
            (_, WorkloadLifecycleAction::Disable) => ("disabled", "status = 'active'", Some("disabled_at")),
            (_, WorkloadLifecycleAction::Revoke) => ("revoked", "status IN ('active', 'disabled')", Some("revoked_at")),
        };

        let mut tx = self.pool.begin().await?;
        set_verified_context(&mut tx, &context.tenant_id, &context.actor_subject_id).await?;

        // Certificate activation must serialize with issuer/workload lifecycle
        // writers and with dispatch. Follow dispatch's parent lock order:
        // issuer -> workload -> certificate. The subsequent UPDATE retains its
        // status/validity predicates as a second fail-closed check.
        if entity == EntityKind::Certificate && action == WorkloadLifecycleAction::Activate {
            let parents: Option<(String, String, String)> = sqlx::query_as(
                "SELECT issuer_id, workload_id, environment FROM aegis_authority.workload_certificates WHERE tenant_id = $1 AND certificate_id = $2"
            )
            .bind(&context.tenant_id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((issuer_id, workload_id, environment)) = parents else {
                tx.rollback().await?;
                return Err(WorkloadLifecycleError::StaleOrInvalidTransition);
            };

            let issuer_active: Option<String> = sqlx::query_scalar(
                "SELECT issuer_id FROM aegis_authority.workload_trust_issuers WHERE tenant_id = $1 AND issuer_id = $2 AND environment = $3 AND status = 'active' AND not_before <= clock_timestamp() AND not_after > clock_timestamp() FOR SHARE"
            )
            .bind(&context.tenant_id)
            .bind(&issuer_id)
            .bind(&environment)
            .fetch_optional(&mut *tx)
            .await?;
            if issuer_active.is_none() {
                tx.rollback().await?;
                return Err(WorkloadLifecycleError::StaleOrInvalidTransition);
            }

            let workload_active: Option<String> = sqlx::query_scalar(
                "SELECT workload_id FROM aegis_authority.workload_identities WHERE tenant_id = $1 AND workload_id = $2 AND environment = $3 AND status = 'active' FOR SHARE"
            )
            .bind(&context.tenant_id)
            .bind(&workload_id)
            .bind(&environment)
            .fetch_optional(&mut *tx)
            .await?;
            if workload_active.is_none() {
                tx.rollback().await?;
                return Err(WorkloadLifecycleError::StaleOrInvalidTransition);
            }
        }

        // Identifiers and predicates above are closed enums, never caller input.
        let timestamp_set = timestamp_column
            .map(|column| format!(", {column} = clock_timestamp()"))
            .unwrap_or_default();
        let (reason_set, row_version_parameter) = if entity == EntityKind::Issuer {
            (String::new(), "$4")
        } else {
            (", reason_code = $4".to_owned(), "$5")
        };
        let statement = format!(
            "UPDATE aegis_authority.{} SET status = $3{} , row_version = row_version + 1, updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond'){} WHERE tenant_id = $1 AND {} = $2 AND row_version = {} AND ({}) RETURNING status, row_version",
            entity.table(), reason_set, timestamp_set, entity.id_column(),
            row_version_parameter, predicate
        );
        let mut update = sqlx::query_as::<_, (String, i64)>(&statement)
            .bind(&context.tenant_id)
            .bind(id)
            .bind(target);
        if entity != EntityKind::Issuer {
            update = update.bind(reason);
        }
        let updated: Option<(String, i64)> = update
            .bind(expected_row_version)
            .fetch_optional(&mut *tx)
            .await?;

        let Some((status, row_version)) = updated else {
            tx.rollback().await?;
            return Err(WorkloadLifecycleError::StaleOrInvalidTransition);
        };

        let (workload_id, certificate_id, issuer_id) = match entity {
            EntityKind::Issuer => (None, None, Some(id)),
            EntityKind::Workload => (Some(id), None, None),
            EntityKind::Certificate => (None, Some(id), None),
        };
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identity_audit_events              (tenant_id, event_id, event_type, workload_id, certificate_id, issuer_id,               actor_subject_id, correlation_id, reason_code, details)              VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,                      jsonb_build_object('status', $10::text, 'row_version', $11::bigint))"
        )
        .bind(&context.tenant_id)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(entity.audit_event(action))
        .bind(workload_id)
        .bind(certificate_id)
        .bind(issuer_id)
        .bind(&context.actor_subject_id)
        .bind(correlation)
        .bind(reason)
        .bind(&status)
        .bind(row_version)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(WorkloadLifecycleResult {
            entity_id: id.to_owned(),
            status,
            row_version,
            tenant_id: context.tenant_id.clone(),
        })
    }
}

async fn set_verified_context(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    actor_subject_id: &str,
) -> Result<(), sqlx::Error> {
    if tenant_id.trim().is_empty() || actor_subject_id.trim().is_empty() {
        return Err(sqlx::Error::Protocol("verified tenant and actor context are required".into()));
    }
    sqlx::query(
        "SELECT set_config('aegis.tenant_id', $1, true),                 set_config('aegis.actor_subject_id', $2, true)"
    )
    .bind(tenant_id)
    .bind(actor_subject_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn postgres_workload_entities_transition_with_tenant_scope_and_audit() {
        use chrono::{Duration, Utc};
        use sqlx::PgPool;

        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL absent; skipping PostgreSQL workload lifecycle integration test");
            return;
        };
        let pool = PgPool::connect(&database_url).await.expect("connect PostgreSQL");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let tenant = format!("tenant-{suffix}");
        let foreign_tenant = format!("foreign-{suffix}");
        let actor = format!("human:workload-operator-{suffix}");
        let issuer = format!("issuer-{suffix}");
        let workload = format!("workload-{suffix}");
        let certificate = format!("certificate-{suffix}");
        let dns_san = format!("worker-{suffix}.example.test");
        let now = Utc::now();
        let issuer_fingerprint = [0x31u8; 32];
        let certificate_fingerprint = [0x42u8; 32];

        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_trust_issuers
               (tenant_id, issuer_id, environment, trust_domain, issuer_name,
                certificate_fingerprint, status, not_before, not_after, created_by)
               VALUES ($1, $2, 'test', $3, 'Lifecycle test issuer',
                       $4, 'pending', $5, $6, $7)"#
        )
        .bind(&tenant).bind(&issuer).bind(format!("{tenant}.example.test"))
        .bind(issuer_fingerprint.as_slice())
        .bind(now - Duration::hours(1)).bind(now + Duration::days(2)).bind(&actor)
        .execute(&pool).await.expect("seed pending issuer");

        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_identities
               (tenant_id, workload_id, principal_subject_id, environment, dns_san,
                status, created_by)
               VALUES ($1, $2, $3, 'test', $4, 'pending', $5)"#
        )
        .bind(&tenant).bind(&workload).bind(format!("spiffe://{tenant}/worker"))
        .bind(&dns_san).bind(&actor)
        .execute(&pool).await.expect("seed pending workload");

        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_certificates
               (tenant_id, certificate_id, workload_id, issuer_id, environment, dns_san,
                certificate_serial_hex, certificate_fingerprint,
                certificate_not_before, certificate_not_after,
                registration_not_before, registration_not_after, status, created_by)
               VALUES ($1, $2, $3, $4, 'test', $5, $6, $7, $8, $9, $8, $9, 'pending', $10)"#
        )
        .bind(&tenant).bind(&certificate).bind(&workload).bind(&issuer).bind(&dns_san)
        .bind(format!("ab{}", &suffix[..16])).bind(certificate_fingerprint.as_slice())
        .bind(now - Duration::minutes(5)).bind(now + Duration::days(1)).bind(&actor)
        .execute(&pool).await.expect("seed pending certificate");

        let repository = PostgresWorkloadLifecycleRepository::new(pool.clone());
        let authorized = VerifiedWorkloadLifecycleContext::from_verified_server_context(
            tenant.clone(), actor.clone(),
            [WorkloadLifecycleAction::Activate, WorkloadLifecycleAction::Disable, WorkloadLifecycleAction::Revoke]
        ).expect("authorized lifecycle context");

        // Force the audit insert to fail for one correlation ID. The lifecycle
        // UPDATE and audit INSERT must share one transaction: the issuer must
        // remain pending at row_version 1 when the audit write is rejected.
        let fail_correlation = format!("corr-audit-failure-{suffix}");
        let fail_function = format!("aegis_authority.test_audit_fail_{suffix}");
        let fail_trigger = format!("workload_audit_fail_{suffix}");
        sqlx::query(&format!(
            "CREATE FUNCTION {fail_function}() RETURNS trigger LANGUAGE plpgsql AS $audit$ BEGIN RAISE EXCEPTION 'injected audit failure for atomicity test'; END; $audit$"
        )).execute(&pool).await.expect("create isolated audit failure trigger function");
        sqlx::query(&format!(
            "CREATE TRIGGER {fail_trigger} BEFORE INSERT ON aegis_authority.workload_identity_audit_events FOR EACH ROW WHEN (NEW.correlation_id = '{fail_correlation}') EXECUTE FUNCTION {fail_function}()"
        )).execute(&pool).await.expect("create isolated audit failure trigger");
        assert!(matches!(
            repository.activate_issuer(
                &authorized, &issuer, 1, "issuer-activation", &fail_correlation
            ).await,
            Err(WorkloadLifecycleError::Database(_))
        ), "audit insertion failure must fail the lifecycle operation");
        let (issuer_status_after_audit_failure, issuer_version_after_audit_failure):
            (String, i64) = sqlx::query_as(
                "SELECT status, row_version FROM aegis_authority.workload_trust_issuers WHERE tenant_id = $1 AND issuer_id = $2"
            ).bind(&tenant).bind(&issuer).fetch_one(&pool).await
             .expect("read issuer after failed audit transaction");
        assert_eq!(
            (issuer_status_after_audit_failure.as_str(), issuer_version_after_audit_failure),
            ("pending", 1),
            "failed audit write must roll back the entity status and row version"
        );
        sqlx::query(&format!(
            "DROP TRIGGER {fail_trigger} ON aegis_authority.workload_identity_audit_events"
        )).execute(&pool).await.expect("drop isolated audit failure trigger");
        sqlx::query(&format!("DROP FUNCTION {fail_function}()"))
            .execute(&pool).await.expect("drop isolated audit failure trigger function");

        let expired_issuer = format!("expired-issuer-{suffix}");
        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_trust_issuers
               (tenant_id, issuer_id, environment, trust_domain, issuer_name,
                certificate_fingerprint, status, not_before, not_after, created_by)
               VALUES ($1, $2, 'test', $3, 'Expired lifecycle test issuer',
                       $4, 'pending', $5, $6, $7)"#
        )
        .bind(&tenant).bind(&expired_issuer).bind(format!("{tenant}.expired.example.test"))
        .bind([0x53u8; 32].as_slice())
        .bind(now - Duration::hours(3)).bind(now - Duration::hours(1)).bind(&actor)
        .execute(&pool).await.expect("seed expired pending issuer");
        assert!(matches!(
            repository.activate_issuer(&authorized, &expired_issuer, 1, "expired-issuer", "corr-expired-issuer").await,
            Err(WorkloadLifecycleError::StaleOrInvalidTransition)
        ), "expired issuer must not be activated");

        let issuer_result = repository.activate_issuer(
            &authorized, &issuer, 1, "issuer-activation", "corr-issuer"
        ).await.expect("activate pending issuer");
        assert_eq!((issuer_result.entity_id.as_str(), issuer_result.status.as_str(), issuer_result.row_version),
                   (issuer.as_str(), "active", 2));

        let workload_result = repository.activate_workload(
            &authorized, &workload, 1, "workload-activation", "corr-workload"
        ).await.expect("activate pending workload");
        assert_eq!((workload_result.entity_id.as_str(), workload_result.status.as_str(), workload_result.row_version),
                   (workload.as_str(), "active", 2));

        let expired_certificate = format!("expired-certificate-{suffix}");
        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_certificates
               (tenant_id, certificate_id, workload_id, issuer_id, environment, dns_san,
                certificate_serial_hex, certificate_fingerprint,
                certificate_not_before, certificate_not_after,
                registration_not_before, registration_not_after, status, created_by)
               VALUES ($1, $2, $3, $4, 'test', $5, $6, $7, $8, $9, $8, $9, 'pending', $10)"#
        )
        .bind(&tenant).bind(&expired_certificate).bind(&workload).bind(&issuer).bind(&dns_san)
        .bind(format!("cd{}",&suffix[..16])).bind([0x64u8; 32].as_slice())
        .bind(now - Duration::hours(3)).bind(now - Duration::hours(1)).bind(&actor)
        .execute(&pool).await.expect("seed expired pending certificate");
        assert!(matches!(
            repository.activate_certificate(&authorized, &expired_certificate, 1, "expired-certificate", "corr-expired-certificate").await,
            Err(WorkloadLifecycleError::StaleOrInvalidTransition)
        ), "expired certificate and registration window must not be activated");

        let disabled_workload = format!("disabled-parent-workload-{suffix}");
        let disabled_workload_san = format!("disabled-{suffix}.example.test");
        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_identities
               (tenant_id, workload_id, principal_subject_id, environment, dns_san,
                status, created_by)
               VALUES ($1, $2, $3, 'test', $4, 'disabled', $5)"#
        )
        .bind(&tenant).bind(&disabled_workload)
        .bind(format!("spiffe://{tenant}/disabled-worker"))
        .bind(&disabled_workload_san).bind(&actor)
        .execute(&pool).await.expect("seed disabled parent workload");
        let disabled_parent_certificate = format!("disabled-parent-certificate-{suffix}");
        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_certificates
               (tenant_id, certificate_id, workload_id, issuer_id, environment, dns_san,
                certificate_serial_hex, certificate_fingerprint,
                certificate_not_before, certificate_not_after,
                registration_not_before, registration_not_after, status, created_by)
               VALUES ($1, $2, $3, $4, 'test', $5, $6, $7, $8, $9, $8, $9, 'pending', $10)"#
        )
        .bind(&tenant).bind(&disabled_parent_certificate).bind(&disabled_workload).bind(&issuer)
        .bind(&disabled_workload_san).bind(format!("de{}",&suffix[..16]))
        .bind([0x75u8; 32].as_slice()).bind(now - Duration::minutes(5))
        .bind(now + Duration::days(1)).bind(&actor)
        .execute(&pool).await.expect("seed certificate with disabled workload");
        assert!(matches!(
            repository.activate_certificate(&authorized, &disabled_parent_certificate, 1, "inactive-parent", "corr-inactive-workload").await,
            Err(WorkloadLifecycleError::StaleOrInvalidTransition)
        ), "certificate must not activate when its workload is disabled");

        let disabled_issuer = format!("disabled-parent-issuer-{suffix}");
        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_trust_issuers
               (tenant_id, issuer_id, environment, trust_domain, issuer_name,
                certificate_fingerprint, status, not_before, not_after, created_by)
               VALUES ($1, $2, 'test', $3, 'Disabled parent issuer',
                       $4, 'disabled', $5, $6, $7)"#
        )
        .bind(&tenant).bind(&disabled_issuer).bind(format!("{tenant}.disabled.example.test"))
        .bind([0x86u8; 32].as_slice()).bind(now - Duration::hours(1))
        .bind(now + Duration::days(1)).bind(&actor)
        .execute(&pool).await.expect("seed disabled parent issuer");
        let disabled_issuer_certificate = format!("disabled-issuer-certificate-{suffix}");
        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_certificates
               (tenant_id, certificate_id, workload_id, issuer_id, environment, dns_san,
                certificate_serial_hex, certificate_fingerprint,
                certificate_not_before, certificate_not_after,
                registration_not_before, registration_not_after, status, created_by)
               VALUES ($1, $2, $3, $4, 'test', $5, $6, $7, $8, $9, $8, $9, 'pending', $10)"#
        )
        .bind(&tenant).bind(&disabled_issuer_certificate).bind(&workload).bind(&disabled_issuer)
        .bind(&dns_san).bind(format!("ef{}",&suffix[..16]))
        .bind([0x97u8; 32].as_slice()).bind(now - Duration::minutes(5))
        .bind(now + Duration::days(1)).bind(&actor)
        .execute(&pool).await.expect("seed certificate with disabled issuer");
        assert!(matches!(
            repository.activate_certificate(&authorized, &disabled_issuer_certificate, 1, "inactive-parent", "corr-inactive-issuer").await,
            Err(WorkloadLifecycleError::StaleOrInvalidTransition)
        ), "certificate must not activate when its issuer is disabled");

        let certificate_result = repository.activate_certificate(
            &authorized, &certificate, 1, "certificate-activation", "corr-certificate"
        ).await.expect("activate pending certificate");
        assert_eq!((certificate_result.entity_id.as_str(), certificate_result.status.as_str(), certificate_result.row_version),
                   (certificate.as_str(), "active", 2));

        let activation_only = VerifiedWorkloadLifecycleContext::from_verified_server_context(
            tenant.clone(), actor.clone(), [WorkloadLifecycleAction::Activate]
        ).expect("activation-only context");
        assert!(matches!(
            repository.revoke_workload(&activation_only, &workload, 2, "unauthorized", "corr-denied").await,
            Err(WorkloadLifecycleError::NotAuthorized)
        ));

        let foreign = VerifiedWorkloadLifecycleContext::from_verified_server_context(
            foreign_tenant, actor.clone(), [WorkloadLifecycleAction::Revoke]
        ).expect("foreign tenant context");
        assert!(matches!(
            repository.revoke_certificate(&foreign, &certificate, 2, "foreign", "corr-foreign").await,
            Err(WorkloadLifecycleError::StaleOrInvalidTransition)
        ));

        let activated_at: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
            "SELECT activated_at FROM aegis_authority.workload_certificates WHERE tenant_id = $1 AND certificate_id = $2"
        ).bind(&tenant).bind(&certificate).fetch_one(&pool).await.expect("read certificate activation timestamp");
        assert!(activated_at.is_some(), "certificate activation must record activated_at");

        // Two lifecycle writers race with the same expected version. The row-version
        // predicate must allow exactly one transition and reject the stale contender.
        let (issuer_disable_a, issuer_disable_b) = tokio::join!(
            repository.disable_issuer(&authorized, &issuer, 2, "operator-disable-a", "corr-issuer-a"),
            repository.disable_issuer(&authorized, &issuer, 2, "operator-disable-b", "corr-issuer-b")
        );
        let issuer_disabled = match (issuer_disable_a, issuer_disable_b) {
            (Ok(result), Err(WorkloadLifecycleError::StaleOrInvalidTransition))
            | (Err(WorkloadLifecycleError::StaleOrInvalidTransition), Ok(result)) => result,
            other => panic!("expected exactly one concurrent issuer transition to win: {other:?}"),
        };
        assert_eq!((issuer_disabled.status.as_str(), issuer_disabled.row_version), ("disabled", 3));
        let issuer_revoked = repository.revoke_issuer(
            &authorized, &issuer, 3, "issuer-revoked", "corr-issuer-revoke"
        ).await.expect("revoke disabled issuer");
        assert_eq!((issuer_revoked.status.as_str(), issuer_revoked.row_version), ("revoked", 4));

        let disabled = repository.disable_workload(
            &authorized, &workload, 2, "planned-disable", "corr-disable"
        ).await.expect("disable active workload");
        assert_eq!((disabled.status.as_str(), disabled.row_version), ("disabled", 3));
        assert!(matches!(
            repository.activate_workload(&authorized, &workload, 3, "no-reactivation", "corr-reactivate").await,
            Err(WorkloadLifecycleError::StaleOrInvalidTransition)
        ));
        let workload_revoked = repository.revoke_workload(
            &authorized, &workload, 3, "workload-revoked", "corr-workload-revoke"
        ).await.expect("revoke disabled workload");
        assert_eq!((workload_revoked.status.as_str(), workload_revoked.row_version), ("revoked", 4));

        let certificate_disabled = repository.disable_certificate(
            &authorized, &certificate, 2, "certificate-disabled", "corr-certificate-disable"
        ).await.expect("disable active certificate");
        assert_eq!((certificate_disabled.status.as_str(), certificate_disabled.row_version), ("disabled", 3));
        let certificate_revoked = repository.revoke_certificate(
            &authorized, &certificate, 3, "certificate-revoked", "corr-certificate-revoke"
        ).await.expect("revoke disabled certificate");
        assert_eq!((certificate_revoked.status.as_str(), certificate_revoked.row_version), ("revoked", 4));

        let audit_count: i64 = sqlx::query_scalar(
            r#"SELECT count(*) FROM aegis_authority.workload_identity_audit_events
               WHERE tenant_id = $1 AND actor_subject_id = $2"#
        ).bind(&tenant).bind(&actor).fetch_one(&pool).await.expect("count workload lifecycle audits");
        assert_eq!(audit_count, 9, "successful transitions only; denied and stale attempts add no audit event");
    }

    #[test]
    fn lifecycle_context_rejects_missing_trusted_identity() {
        assert!(matches!(
            VerifiedWorkloadLifecycleContext::from_verified_server_context(
                String::new(), "human:operator".into(), [WorkloadLifecycleAction::Revoke]
            ),
            Err(WorkloadLifecycleError::InvalidTrustedContext)
        ));
    }

    #[test]
    fn lifecycle_context_enforces_action_specific_authority() {
        let context = VerifiedWorkloadLifecycleContext::from_verified_server_context(
            "tenant-a".into(), "human:operator".into(), [WorkloadLifecycleAction::Activate]
        ).expect("trusted context");
        assert!(context.authorize(WorkloadLifecycleAction::Activate).is_ok());
        assert!(matches!(
            context.authorize(WorkloadLifecycleAction::Revoke),
            Err(WorkloadLifecycleError::NotAuthorized)
        ));
    }

    #[test]
    fn lifecycle_audit_event_mapping_is_closed_and_entity_specific() {
        assert_eq!(EntityKind::Issuer.audit_event(WorkloadLifecycleAction::Revoke), "issuer_revoked");
        assert_eq!(EntityKind::Workload.audit_event(WorkloadLifecycleAction::Disable), "workload_disabled");
        assert_eq!(EntityKind::Certificate.audit_event(WorkloadLifecycleAction::Activate), "certificate_activated");
    }

    async fn seed_active_parent_and_pending_certificate(
        pool: &sqlx::PgPool,
        suffix: &str,
        tenant: &str,
        actor: &str,
    ) -> (String, String, String) {
        use chrono::{Duration, Utc};
        let issuer = format!("race-issuer-{suffix}");
        let workload = format!("race-workload-{suffix}");
        let certificate = format!("race-certificate-{suffix}");
        let now = Utc::now();
        let dns_san = format!("race-{suffix}.example.test");
        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_trust_issuers
               (tenant_id, issuer_id, environment, trust_domain, issuer_name,
                certificate_fingerprint, status, not_before, not_after, created_by)
               VALUES ($1, $2, 'test', $3, 'Race test issuer',
                       $4, 'pending', $5, $6, $7)"#
        )
        .bind(tenant).bind(&issuer).bind(format!("{tenant}.race.example.test"))
        .bind([0x51u8; 32].as_slice())
        .bind(now - Duration::hours(1)).bind(now + Duration::days(2)).bind(actor)
        .execute(pool).await.expect("seed race-test issuer");
        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_identities
               (tenant_id, workload_id, principal_subject_id, environment, dns_san,
                status, created_by)
               VALUES ($1, $2, $3, 'test', $4, 'pending', $5)"#
        )
        .bind(tenant).bind(&workload).bind(format!("spiffe://{tenant}/{workload}"))
        .bind(&dns_san).bind(actor)
        .execute(pool).await.expect("seed race-test workload");
        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_certificates
               (tenant_id, certificate_id, workload_id, issuer_id, environment, dns_san,
                certificate_serial_hex, certificate_fingerprint,
                certificate_not_before, certificate_not_after,
                registration_not_before, registration_not_after, status, created_by)
               VALUES ($1, $2, $3, $4, 'test', $5, $6, $7, $8, $9, $8, $9, 'pending', $10)"#
        )
        .bind(tenant).bind(&certificate).bind(&workload).bind(&issuer).bind(&dns_san)
        .bind(format!("fa{}", &uuid::Uuid::new_v4().simple().to_string()[..16]))
        .bind([0x62u8; 32].as_slice())
        .bind(now - Duration::minutes(5)).bind(now + Duration::days(1)).bind(actor)
        .execute(pool).await.expect("seed race-test certificate");
        let repository = PostgresWorkloadLifecycleRepository::new(pool.clone());
        let context = VerifiedWorkloadLifecycleContext::from_verified_server_context(
            tenant.to_owned(), actor.to_owned(), [WorkloadLifecycleAction::Activate]
        ).expect("race-test activation context");
        repository.activate_issuer(&context, &issuer, 1, "race-setup", &format!("setup-{suffix}-issuer"))
            .await.expect("activate race-test issuer");
        repository.activate_workload(&context, &workload, 1, "race-setup", &format!("setup-{suffix}-workload"))
            .await.expect("activate race-test workload");
        (issuer, workload, certificate)
    }

    async fn wait_until_backend_is_blocked_by(
        pool: &sqlx::PgPool,
        blocker_pid: i32,
    ) {
        use std::time::Duration;
        let wait = async {
            loop {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(a.pid)))"
                )
                .bind(blocker_pid)
                .fetch_one(pool)
                .await
                .expect("inspect PostgreSQL lock wait");
                if blocked { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), wait)
            .await
            .expect("activation query should reach the deliberately held parent-row lock");
    }

    #[tokio::test]
    async fn certificate_activation_rechecks_issuer_after_concurrent_revocation() {
        use sqlx::PgPool;
        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL absent; skipping PostgreSQL issuer activation race test");
            return;
        };
        let pool = PgPool::connect(&database_url).await.expect("connect PostgreSQL");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let tenant = format!("race-tenant-{suffix}");
        let actor = format!("human:race-operator-{suffix}");
        let (issuer, _workload, certificate) =
            seed_active_parent_and_pending_certificate(&pool, &suffix, &tenant, &actor).await;
        let context = VerifiedWorkloadLifecycleContext::from_verified_server_context(
            tenant.clone(), actor, [WorkloadLifecycleAction::Activate]
        ).expect("certificate activation context");
        let repository = PostgresWorkloadLifecycleRepository::new(pool.clone());

        let mut blocker = pool.begin().await.expect("begin issuer lock transaction");
        set_verified_context(&mut blocker, &tenant, "human:race-lock-holder").await.expect("set tenant context");
        let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker).await.expect("read blocker pid");
        sqlx::query_scalar::<_, String>(
            "SELECT issuer_id FROM aegis_authority.workload_trust_issuers WHERE tenant_id = $1 AND issuer_id = $2 FOR UPDATE"
        ).bind(&tenant).bind(&issuer).fetch_one(&mut *blocker).await
            .expect("hold issuer row lock");

        let activation = tokio::spawn(async move {
            repository.activate_certificate(&context, &certificate, 1, "concurrent-activation", "race-issuer-activation").await
        });
        wait_until_backend_is_blocked_by(&pool, blocker_pid).await;
        sqlx::query(
            "UPDATE aegis_authority.workload_trust_issuers SET status = 'revoked', row_version = row_version + 1 WHERE tenant_id = $1 AND issuer_id = $2"
        ).bind(&tenant).bind(&issuer).execute(&mut *blocker).await
            .expect("revoke issuer while holding its row lock");
        blocker.commit().await.expect("commit issuer revocation");
        assert!(matches!(
            activation.await.expect("join activation task"),
            Err(WorkloadLifecycleError::StaleOrInvalidTransition)
        ), "certificate activation must observe the committed issuer revocation");
        pool.close().await;
    }

    #[tokio::test]
    async fn certificate_activation_rechecks_workload_after_concurrent_disablement() {
        use sqlx::PgPool;
        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL absent; skipping PostgreSQL workload activation race test");
            return;
        };
        let pool = PgPool::connect(&database_url).await.expect("connect PostgreSQL");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let tenant = format!("race-tenant-{suffix}");
        let actor = format!("human:race-operator-{suffix}");
        let (_issuer, workload, certificate) =
            seed_active_parent_and_pending_certificate(&pool, &suffix, &tenant, &actor).await;
        let context = VerifiedWorkloadLifecycleContext::from_verified_server_context(
            tenant.clone(), actor, [WorkloadLifecycleAction::Activate]
        ).expect("certificate activation context");
        let repository = PostgresWorkloadLifecycleRepository::new(pool.clone());

        let mut blocker = pool.begin().await.expect("begin workload lock transaction");
        set_verified_context(&mut blocker, &tenant, "human:race-lock-holder").await.expect("set tenant context");
        let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *blocker).await.expect("read blocker pid");
        sqlx::query_scalar::<_, String>(
            "SELECT workload_id FROM aegis_authority.workload_identities WHERE tenant_id = $1 AND workload_id = $2 FOR UPDATE"
        ).bind(&tenant).bind(&workload).fetch_one(&mut *blocker).await
            .expect("hold workload row lock");

        let activation = tokio::spawn(async move {
            repository.activate_certificate(&context, &certificate, 1, "concurrent-activation", "race-workload-activation").await
        });
        wait_until_backend_is_blocked_by(&pool, blocker_pid).await;
        sqlx::query(
            "UPDATE aegis_authority.workload_identities SET status = 'disabled', row_version = row_version + 1 WHERE tenant_id = $1 AND workload_id = $2"
        ).bind(&tenant).bind(&workload).execute(&mut *blocker).await
            .expect("disable workload while holding its row lock");
        blocker.commit().await.expect("commit workload disablement");
        assert!(matches!(
            activation.await.expect("join activation task"),
            Err(WorkloadLifecycleError::StaleOrInvalidTransition)
        ), "certificate activation must observe the committed workload disablement");
        pool.close().await;
    }

    #[tokio::test]
    async fn certificate_trust_identity_cannot_be_reassigned_after_registration() {
        use chrono::{Duration, Utc};
        use sqlx::PgPool;

        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL absent; skipping PostgreSQL certificate identity immutability test");
            return;
        };
        let pool = PgPool::connect(&database_url).await.expect("connect PostgreSQL");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let tenant = format!("certificate-identity-tenant-{suffix}");
        let actor = format!("human:certificate-identity-operator-{suffix}");
        let (issuer, _workload, certificate) =
            seed_active_parent_and_pending_certificate(&pool, &suffix, &tenant, &actor).await;

        // Seed a second valid issuer in the same tenant. The attempted update
        // must be rejected by the immutability trigger, not by a missing FK.
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'test',$3,'Alternate issuer',$4,'active',$5,$6,$7)"
        )
        .bind(&tenant)
        .bind(format!("alternate-issuer-{suffix}"))
        .bind(format!("{tenant}.alternate.example.test"))
        .bind([0x73u8; 32].as_slice())
        .bind(Utc::now() - Duration::hours(1))
        .bind(Utc::now() + Duration::days(1))
        .bind(&actor)
        .execute(&pool)
        .await
        .expect("seed alternate valid issuer");

        let mut tx = pool.begin().await.expect("begin certificate reassignment attempt");
        set_verified_context(&mut tx, &tenant, &actor).await.expect("set verified tenant context");
        let reassignment = sqlx::query(
            "UPDATE aegis_authority.workload_certificates SET issuer_id = $3, row_version = row_version + 1, updated_at = clock_timestamp() WHERE tenant_id = $1 AND certificate_id = $2"
        )
        .bind(&tenant)
        .bind(&certificate)
        .bind(format!("alternate-issuer-{suffix}"))
        .execute(&mut *tx)
        .await;
        assert!(
            reassignment.is_err(),
            "certificate issuer reassignment must be rejected by the immutable trust-identity trigger"
        );
        tx.rollback().await.expect("rollback rejected reassignment transaction");

        let stored_issuer: String = sqlx::query_scalar(
            "SELECT issuer_id FROM aegis_authority.workload_certificates WHERE tenant_id = $1 AND certificate_id = $2"
        )
        .bind(&tenant)
        .bind(&certificate)
        .fetch_one(&pool)
        .await
        .expect("read unchanged certificate issuer");
        assert_eq!(stored_issuer, issuer, "certificate parent issuer must remain unchanged");

        pool.close().await;
    }

}
