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
            (_, WorkloadLifecycleAction::Activate) => ("active", "status = 'pending'", None),
            (EntityKind::Issuer, WorkloadLifecycleAction::Disable) => ("disabled", "status = 'active'", None),
            (EntityKind::Issuer, WorkloadLifecycleAction::Revoke) => ("revoked", "status IN ('active', 'disabled')", None),
            (_, WorkloadLifecycleAction::Disable) => ("disabled", "status = 'active'", Some("disabled_at")),
            (_, WorkloadLifecycleAction::Revoke) => ("revoked", "status IN ('active', 'disabled')", Some("revoked_at")),
        };

        let mut tx = self.pool.begin().await?;
        set_verified_context(&mut tx, &context.tenant_id, &context.actor_subject_id).await?;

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
}
