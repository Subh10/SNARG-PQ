//! Runtime-integrated verifier-profile allocation and registration.
//!
//! The allocator is invoked only through this repository. Tenant and actor
//! identity are carried by a non-deserializable context constructed by trusted
//! in-crate authentication code. A reservation and profile registration occur
//! in one PostgreSQL transaction; failed registration rolls the reservation
//! back, while a separately committed reservation remains permanently burned.
//!
//! Experimental reference implementation; production PKI and role provisioning
//! remain deployment responsibilities.

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};

#[derive(Clone, Debug)]
pub struct VerifiedRegistrarContext {
    tenant_id: String,
    actor_subject_id: String,
}

impl VerifiedRegistrarContext {
    /// Only trusted server-side authentication/authorization code may construct
    /// this context. Do not expose it through request parsing or model output.
    pub(crate) fn from_verified_server_context(
        tenant_id: String,
        actor_subject_id: String,
    ) -> Result<Self, ProfileRegistrationError> {
        if tenant_id.trim().is_empty() || actor_subject_id.trim().is_empty() {
            return Err(ProfileRegistrationError::InvalidTrustedContext);
        }
        Ok(Self { tenant_id, actor_subject_id })
    }
}

#[derive(Clone, Debug)]
pub struct NewVerifierProfile {
    pub profile_id: String,
    pub issuer_id: String,
    pub environment: String,
    pub trust_anchor_sha256: [u8; 32],
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub reason_code: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisteredVerifierProfile {
    pub profile_id: String,
    pub profile_version: i64,
    pub reservation_id: uuid::Uuid,
    pub tenant_id: String,
    pub environment: String,
}

#[derive(Debug)]
pub enum ProfileRegistrationError {
    InvalidTrustedContext,
    InvalidInput,
    Database(sqlx::Error),
    ReservationNotConsumed,
}

impl From<sqlx::Error> for ProfileRegistrationError {
    fn from(error: sqlx::Error) -> Self { Self::Database(error) }
}

pub struct PostgresVerifierProfileRepository {
    pool: PgPool,
}

impl PostgresVerifierProfileRepository {
    pub fn new(pool: PgPool) -> Self { Self { pool } }

    /// Allocate and register a profile atomically.
    ///
    /// The tenant and actor GUCs are derived only from the verified context.
    /// The application DB role must be granted EXECUTE on the allocator
    /// function, SELECT on reservation rows, and INSERT on profile rows; it
    /// must not receive direct write privileges on counters/reservations/events.
    pub async fn reserve_and_register(
        &self,
        registrar: &VerifiedRegistrarContext,
        profile: &NewVerifierProfile,
    ) -> Result<RegisteredVerifierProfile, ProfileRegistrationError> {
        if profile.profile_id.trim().is_empty()
            || profile.profile_id.len() > 200
            || profile.issuer_id.trim().is_empty()
            || profile.environment.trim().is_empty()
            || profile.reason_code.trim().is_empty()
            || profile.reason_code.len() > 200
            || profile.not_after <= profile.not_before
        {
            return Err(ProfileRegistrationError::InvalidInput);
        }

        let mut tx = self.pool.begin().await?;
        set_verified_context(&mut tx, &registrar.tenant_id, &registrar.actor_subject_id).await?;

        let reservation: (i64, uuid::Uuid) = sqlx::query_as(
            r#"SELECT allocated_version, allocated_reservation_id
             FROM aegis_authority.reserve_workload_verifier_profile_version(
               $1, $2, $3, $4, $5, $6, $7)"#
        )
        .bind(&profile.profile_id)
        .bind(&profile.issuer_id)
        .bind(&profile.environment)
        .bind(profile.trust_anchor_sha256.as_slice())
        .bind(profile.not_before)
        .bind(profile.not_after)
        .bind(&profile.reason_code)
        .fetch_one(&mut *tx)
        .await?;

        // Read back the immutable reservation rather than copying caller
        // values into the profile row. The INSERT trigger independently checks
        // every immutable field and consumes this exact reservation.
        let registered: Option<i64> = sqlx::query_scalar(
            r#"INSERT INTO aegis_authority.workload_verifier_profiles (
               tenant_id, profile_id, profile_version, version_reservation_id,
               issuer_id, environment, trust_anchor_sha256, status,
               not_before, not_after, created_by
             ) SELECT tenant_id, profile_id, profile_version, reservation_id,
                      issuer_id, environment, trust_anchor_sha256, 'pending',
                      not_before, not_after, created_by
               FROM aegis_authority.workload_verifier_profile_version_reservations
              WHERE tenant_id = $1 AND profile_id = $2 AND profile_version = $3
                AND reservation_id = $4 AND status = 'reserved'
             RETURNING profile_version"#
        )
        .bind(&registrar.tenant_id)
        .bind(&profile.profile_id)
        .bind(reservation.0)
        .bind(reservation.1)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(profile_version) = registered else {
            tx.rollback().await?;
            return Err(ProfileRegistrationError::ReservationNotConsumed);
        };

        tx.commit().await?;
        Ok(RegisteredVerifierProfile {
            profile_id: profile.profile_id.clone(),
            profile_version,
            reservation_id: reservation.1,
            tenant_id: registrar.tenant_id.clone(),
            environment: profile.environment.clone(),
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
        r#"SELECT set_config('aegis.tenant_id', $1, true),
                set_config('aegis.actor_subject_id', $2, true)"#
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
    fn rejects_missing_verified_tenant_or_actor() {
        assert!(matches!(
            VerifiedRegistrarContext::from_verified_server_context(" ".into(), "human:1".into()),
            Err(ProfileRegistrationError::InvalidTrustedContext)
        ));
        assert!(matches!(
            VerifiedRegistrarContext::from_verified_server_context("tenant-a".into(), "".into()),
            Err(ProfileRegistrationError::InvalidTrustedContext)
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_profile_window_before_database_access() {
        let registrar = VerifiedRegistrarContext::from_verified_server_context(
            "tenant-a".into(), "human:registrar".into()
        ).expect("trusted context");
        let now = Utc::now();
        let profile = NewVerifierProfile {
            profile_id: "profile".into(),
            issuer_id: "issuer".into(),
            environment: "prod".into(),
            trust_anchor_sha256: [7u8; 32],
            not_before: now,
            not_after: now,
            reason_code: "initial".into(),
        };
        let pool = PgPool::connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool");
        let repository = PostgresVerifierProfileRepository::new(pool);
        assert!(matches!(
            repository.reserve_and_register(&registrar, &profile).await,
            Err(ProfileRegistrationError::InvalidInput)
        ));
}
}
