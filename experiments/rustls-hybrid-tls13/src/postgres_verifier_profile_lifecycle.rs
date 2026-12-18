//! Authorized runtime operations for the durable verifier-profile lifecycle.
//!
//! The authorization context is constructed only by trusted in-crate server
//! authentication/authorization code. Each transition and its append-only audit
//! event are committed in one tenant-scoped PostgreSQL transaction.
//! This is an experimental reference implementation, not production PKI control.

use std::collections::BTreeSet;

use sqlx::{PgPool, Postgres, Transaction};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProfileLifecycleAction {
    Activate,
    Disable,
    Revoke,
}

impl ProfileLifecycleAction {
    fn audit_event(self) -> &'static str {
        match self {
            Self::Activate => "profile_activated",
            Self::Disable => "profile_disabled",
            Self::Revoke => "profile_revoked",
        }
    }

    fn target_status(self) -> &'static str {
        match self {
            Self::Activate => "active",
            Self::Disable => "disabled",
            Self::Revoke => "revoked",
        }
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedProfileLifecycleContext {
    tenant_id: String,
    actor_subject_id: String,
    allowed_actions: BTreeSet<ProfileLifecycleAction>,
}

impl VerifiedProfileLifecycleContext {
    /// Trusted server-side authorization code is the only constructor.
    /// Never construct this context from request fields, model output, or jobs.
    pub(crate) fn from_verified_server_context(
        tenant_id: String,
        actor_subject_id: String,
        allowed_actions: impl IntoIterator<Item = ProfileLifecycleAction>,
    ) -> Result<Self, ProfileLifecycleError> {
        if tenant_id.trim().is_empty() || actor_subject_id.trim().is_empty() {
            return Err(ProfileLifecycleError::InvalidTrustedContext);
        }
        Ok(Self {
            tenant_id,
            actor_subject_id,
            allowed_actions: allowed_actions.into_iter().collect(),
        })
    }

    fn authorize(&self, action: ProfileLifecycleAction) -> Result<(), ProfileLifecycleError> {
        if self.allowed_actions.contains(&action) {
            Ok(())
        } else {
            Err(ProfileLifecycleError::NotAuthorized)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileLifecycleResult {
    pub profile_id: String,
    pub profile_version: i64,
    pub status: String,
    pub row_version: i64,
    pub tenant_id: String,
}

#[derive(Debug)]
pub enum ProfileLifecycleError {
    InvalidTrustedContext,
    NotAuthorized,
    InvalidInput,
    StaleOrInvalidTransition,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for ProfileLifecycleError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

pub struct PostgresVerifierProfileLifecycleRepository {
    pool: PgPool,
}

impl PostgresVerifierProfileLifecycleRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn activate(
        &self,
        context: &VerifiedProfileLifecycleContext,
        profile_id: &str,
        profile_version: i64,
        expected_row_version: i64,
        reason_code: &str,
        correlation_id: &str,
    ) -> Result<ProfileLifecycleResult, ProfileLifecycleError> {
        self.transition(
            context, ProfileLifecycleAction::Activate, profile_id, profile_version,
            expected_row_version, reason_code, correlation_id,
        ).await
    }

    pub async fn disable(
        &self,
        context: &VerifiedProfileLifecycleContext,
        profile_id: &str,
        profile_version: i64,
        expected_row_version: i64,
        reason_code: &str,
        correlation_id: &str,
    ) -> Result<ProfileLifecycleResult, ProfileLifecycleError> {
        self.transition(
            context, ProfileLifecycleAction::Disable, profile_id, profile_version,
            expected_row_version, reason_code, correlation_id,
        ).await
    }

    pub async fn revoke(
        &self,
        context: &VerifiedProfileLifecycleContext,
        profile_id: &str,
        profile_version: i64,
        expected_row_version: i64,
        reason_code: &str,
        correlation_id: &str,
    ) -> Result<ProfileLifecycleResult, ProfileLifecycleError> {
        self.transition(
            context, ProfileLifecycleAction::Revoke, profile_id, profile_version,
            expected_row_version, reason_code, correlation_id,
        ).await
    }

    async fn transition(
        &self,
        context: &VerifiedProfileLifecycleContext,
        action: ProfileLifecycleAction,
        profile_id: &str,
        profile_version: i64,
        expected_row_version: i64,
        reason_code: &str,
        correlation_id: &str,
    ) -> Result<ProfileLifecycleResult, ProfileLifecycleError> {
        context.authorize(action)?;
        if profile_id.trim().is_empty()
            || profile_id.len() > 200
            || profile_version <= 0
            || expected_row_version <= 0
            || reason_code.trim().is_empty()
            || reason_code.len() > 200
            || correlation_id.trim().is_empty()
            || correlation_id.len() > 200
        {
            return Err(ProfileLifecycleError::InvalidInput);
        }

        let mut tx = self.pool.begin().await?;
        set_verified_context(&mut tx, &context.tenant_id, &context.actor_subject_id).await?;

        // The expected row version is an optimistic concurrency guard. The
        // database trigger independently enforces the one-way state machine.
        // The row update and immutable audit event are atomic.
        let updated: Option<(String, i64)> = sqlx::query_as(
            r#"UPDATE aegis_authority.workload_verifier_profiles
                  SET status = $4,
                      revoked_at = CASE WHEN $4 = 'revoked' THEN clock_timestamp() ELSE NULL END,
                      reason_code = $5,
                      row_version = row_version + 1,
                      updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond')
                WHERE tenant_id = $1
                  AND profile_id = $2
                  AND profile_version = $3
                  AND row_version = $6
                  AND (
                      ($4 = 'active' AND status = 'pending')
                      OR ($4 = 'disabled' AND status = 'active')
                      OR ($4 = 'revoked' AND status IN ('active', 'disabled'))
                  )
                RETURNING status, row_version"#
        )
        .bind(&context.tenant_id)
        .bind(profile_id)
        .bind(profile_version)
        .bind(action.target_status())
        .bind(reason_code)
        .bind(expected_row_version)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((status, row_version)) = updated else {
            tx.rollback().await?;
            return Err(ProfileLifecycleError::StaleOrInvalidTransition);
        };

        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_verifier_profile_audit_events
                (tenant_id, event_id, profile_id, profile_version, event_type,
                 actor_subject_id, correlation_id, reason_code, details)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                       jsonb_build_object('status', $9::text,
                                          'row_version', $10::bigint))"#
        )
        .bind(&context.tenant_id)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(profile_id)
        .bind(profile_version)
        .bind(action.audit_event())
        .bind(&context.actor_subject_id)
        .bind(correlation_id)
        .bind(reason_code)
        .bind(&status)
        .bind(row_version)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(ProfileLifecycleResult {
            profile_id: profile_id.to_owned(),
            profile_version,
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
        return Err(sqlx::Error::Protocol(
            "verified tenant and actor context are required".into(),
        ));
    }
    sqlx::query(
        r#"SELECT set_config('aegis.tenant_id', $1, true),
                  set_config('aegis.actor_subject_id', $2, true)"#,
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
    async fn postgres_lifecycle_transitions_are_tenant_scoped_versioned_and_audited() {
        use chrono::{Duration, Utc};
        use sqlx::PgPool;

        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL absent; skipping PostgreSQL lifecycle integration test");
            return;
        };
        let pool = PgPool::connect(&database_url).await.expect("connect PostgreSQL");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let tenant = format!("tenant-{suffix}");
        let other_tenant = format!("other-{suffix}");
        let issuer = format!("issuer-{suffix}");
        let profile_id = format!("profile-{suffix}");
        let actor = format!("human:registrar-{suffix}");
        let anchor = [0x5au8; 32];
        let now = Utc::now();

        sqlx::query(
            r#"INSERT INTO aegis_authority.workload_trust_issuers
               (tenant_id, issuer_id, environment, trust_domain, issuer_name,
                certificate_fingerprint, status, not_before, not_after, created_by)
               VALUES ($1, $2, 'prod', $3, 'Lifecycle integration issuer',
                       $4, 'active', $5, $6, $7)"#
        )
        .bind(&tenant)
        .bind(&issuer)
        .bind(format!("{tenant}.workloads.example"))
        .bind(anchor.as_slice())
        .bind(now - Duration::hours(1))
        .bind(now + Duration::days(2))
        .bind(&actor)
        .execute(&pool)
        .await
        .expect("seed tenant trust issuer");

        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext::from_verified_server_context(
            tenant.clone(), actor.clone()
        ).expect("verified registrar context");
        let profile = crate::postgres_verifier_profile_repository::NewVerifierProfile {
            profile_id: profile_id.clone(),
            issuer_id: issuer.clone(),
            environment: "prod".into(),
            trust_anchor_sha256: anchor,
            not_before: now - Duration::minutes(5),
            not_after: now + Duration::days(1),
            reason_code: "lifecycle-integration".into(),
        };
        let registered = crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone())
            .reserve_and_register(&registrar, &profile)
            .await
            .expect("register pending verifier profile");
        assert_eq!(registered.profile_version, 1);

        let repository = PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let authorized = VerifiedProfileLifecycleContext::from_verified_server_context(
            tenant.clone(), actor.clone(),
            [ProfileLifecycleAction::Activate, ProfileLifecycleAction::Disable, ProfileLifecycleAction::Revoke]
        ).expect("authorized lifecycle context");

        let activated = repository.activate(
            &authorized, &profile_id, 1, 1, "activate-test", "corr-activate"
        ).await.expect("activate pending profile");
        assert_eq!((activated.status.as_str(), activated.row_version), ("active", 2));

        // An out-of-date writer must not change state or append an audit event.
        assert!(matches!(
            repository.disable(&authorized, &profile_id, 1, 1, "stale-test", "corr-stale").await,
            Err(ProfileLifecycleError::StaleOrInvalidTransition)
        ));

        // A different tenant cannot mutate or observe the tenant-A profile.
        let foreign = VerifiedProfileLifecycleContext::from_verified_server_context(
            other_tenant, actor.clone(), [ProfileLifecycleAction::Revoke]
        ).expect("foreign tenant context");
        assert!(matches!(
            repository.revoke(&foreign, &profile_id, 1, 2, "cross-tenant", "corr-foreign").await,
            Err(ProfileLifecycleError::StaleOrInvalidTransition)
        ));

        let disabled = repository.disable(
            &authorized, &profile_id, 1, 2, "planned-rotation", "corr-disable"
        ).await.expect("disable active profile");
        assert_eq!((disabled.status.as_str(), disabled.row_version), ("disabled", 3));

        let revoked = repository.revoke(
            &authorized, &profile_id, 1, 3, "emergency-revocation", "corr-revoke"
        ).await.expect("revoke disabled profile");
        assert_eq!((revoked.status.as_str(), revoked.row_version), ("revoked", 4));

        let audit_count: i64 = sqlx::query_scalar(
            r#"SELECT count(*) FROM aegis_authority.workload_verifier_profile_audit_events
               WHERE tenant_id = $1 AND profile_id = $2 AND profile_version = 1"#
        )
        .bind(&tenant)
        .bind(&profile_id)
        .fetch_one(&pool)
        .await
        .expect("count lifecycle audit events");
        assert_eq!(audit_count, 3, "only successful transitions are audited");

        let final_status: (String, i64) = sqlx::query_as(
            r#"SELECT status, row_version FROM aegis_authority.workload_verifier_profiles
               WHERE tenant_id = $1 AND profile_id = $2 AND profile_version = 1"#
        )
        .bind(&tenant)
        .bind(&profile_id)
        .fetch_one(&pool)
        .await
        .expect("read final profile state");
        assert_eq!(final_status, ("revoked".into(), 4));

        // Two writers racing on the same expected row version must serialize:
        // exactly one transition succeeds and exactly one audit event is added.
        let concurrent_profile_id = format!("concurrent-{suffix}");
        let concurrent_profile = crate::postgres_verifier_profile_repository::NewVerifierProfile {
            profile_id: concurrent_profile_id.clone(),
            issuer_id: issuer.clone(),
            environment: "prod".into(),
            trust_anchor_sha256: anchor,
            not_before: now - Duration::minutes(5),
            not_after: now + Duration::days(1),
            reason_code: "concurrent-lifecycle-integration".into(),
        };
        repository_profile_register(&pool, &registrar, &concurrent_profile).await;
        repository.activate(
            &authorized, &concurrent_profile_id, 1, 1, "activate-race", "corr-race-activate"
        ).await.expect("activate concurrent profile");

        let left = repository.disable(
            &authorized, &concurrent_profile_id, 1, 2, "concurrent-disable", "corr-race-left"
        );
        let right = repository.disable(
            &authorized, &concurrent_profile_id, 1, 2, "concurrent-disable", "corr-race-right"
        );
        let (left_result, right_result) = tokio::join!(left, right);
        let successes = usize::from(left_result.is_ok()) + usize::from(right_result.is_ok());
        assert_eq!(successes, 1, "only one writer may consume a row version");
        assert!(
            matches!(left_result, Ok(_) | Err(ProfileLifecycleError::StaleOrInvalidTransition))
                && matches!(right_result, Ok(_) | Err(ProfileLifecycleError::StaleOrInvalidTransition))
        );
        let concurrent_state: (String, i64) = sqlx::query_as(
            r#"SELECT status, row_version FROM aegis_authority.workload_verifier_profiles
               WHERE tenant_id = $1 AND profile_id = $2 AND profile_version = 1"#
        )
        .bind(&tenant)
        .bind(&concurrent_profile_id)
        .fetch_one(&pool)
        .await
        .expect("read concurrent lifecycle state");
        assert_eq!(concurrent_state, ("disabled".into(), 3));
        let concurrent_audits: i64 = sqlx::query_scalar(
            r#"SELECT count(*) FROM aegis_authority.workload_verifier_profile_audit_events
               WHERE tenant_id = $1 AND profile_id = $2 AND profile_version = 1
                 AND event_type IN ('profile_activated', 'profile_disabled', 'profile_revoked')"#
        )
        .bind(&tenant)
        .bind(&concurrent_profile_id)
        .fetch_one(&pool)
        .await
        .expect("count concurrent lifecycle audit events");
        assert_eq!(concurrent_audits, 2, "losing writer must not append an audit event");

        // Emergency revocation from active is intentionally supported. A
        // context without revoke authority must be rejected before DB mutation.
        let emergency_profile_id = format!("emergency-{suffix}");
        let emergency_profile = crate::postgres_verifier_profile_repository::NewVerifierProfile {
            profile_id: emergency_profile_id.clone(),
            issuer_id: issuer.clone(),
            environment: "prod".into(),
            trust_anchor_sha256: anchor,
            not_before: now - Duration::minutes(5),
            not_after: now + Duration::days(1),
            reason_code: "emergency-lifecycle-integration".into(),
        };
        repository_profile_register(&pool, &registrar, &emergency_profile).await;
        repository.activate(
            &authorized, &emergency_profile_id, 1, 1, "activate-emergency", "corr-emergency-activate"
        ).await.expect("activate emergency profile");
        let activation_only = VerifiedProfileLifecycleContext::from_verified_server_context(
            tenant.clone(), actor.clone(), [ProfileLifecycleAction::Activate]
        ).expect("activation-only context");
        assert!(matches!(
            repository.revoke(
                &activation_only, &emergency_profile_id, 1, 2,
                "unauthorized-revoke", "corr-unauthorized-revoke"
            ).await,
            Err(ProfileLifecycleError::NotAuthorized)
        ));
        let emergency_revoked = repository.revoke(
            &authorized, &emergency_profile_id, 1, 2,
            "emergency-revocation-from-active", "corr-emergency-revoke"
        ).await.expect("emergency revoke directly from active");
        assert_eq!((emergency_revoked.status.as_str(), emergency_revoked.row_version), ("revoked", 3));
    }

    async fn repository_profile_register(
        pool: &sqlx::PgPool,
        registrar: &crate::postgres_verifier_profile_repository::VerifiedRegistrarContext,
        profile: &crate::postgres_verifier_profile_repository::NewVerifierProfile,
    ) {
        crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone())
            .reserve_and_register(registrar, profile)
            .await
            .expect("register additional lifecycle test profile");
    }

    #[test]
    fn lifecycle_context_rejects_missing_verified_identity() {
        assert!(matches!(
            VerifiedProfileLifecycleContext::from_verified_server_context(
                String::new(), "human:1".into(), [ProfileLifecycleAction::Activate]
            ),
            Err(ProfileLifecycleError::InvalidTrustedContext)
        ));
    }

    #[test]
    fn lifecycle_context_enforces_action_specific_authority() {
        let context = VerifiedProfileLifecycleContext::from_verified_server_context(
            "tenant-a".into(),
            "human:registrar".into(),
            [ProfileLifecycleAction::Activate],
        ).expect("trusted context");
        assert!(context.authorize(ProfileLifecycleAction::Activate).is_ok());
        assert!(matches!(
            context.authorize(ProfileLifecycleAction::Revoke),
            Err(ProfileLifecycleError::NotAuthorized)
        ));
    }
}
