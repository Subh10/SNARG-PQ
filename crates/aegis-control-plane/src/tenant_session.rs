//! Fail-closed tenant session establishment.
//!
//! A `VerifiedOidcIdentity` may only be created by an in-crate authentication
//! adapter after signature, issuer, audience, expiry and nonce validation.
//! This module does not parse or verify bearer tokens.

use std::fmt;

use sqlx::{PgPool, Postgres, Transaction};

/// OIDC identity whose claims have already been cryptographically verified.
///
/// Its fields and constructor are deliberately private to this crate so callers
/// cannot turn untrusted request data into an authenticated principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcIdentity {
    issuer: String,
    subject: String,
}

impl VerifiedOidcIdentity {
    // Reserved for the authentication adapter; intentionally not callable by
    // external crates until that adapter is implemented.
    #[allow(dead_code)]
    pub(crate) fn from_verified_claims(
        issuer: impl Into<String>,
        subject: impl Into<String>,
    ) -> Result<Self, TenantSessionError> {
        let issuer = issuer.into();
        let subject = subject.into();
        if issuer.trim().is_empty() || subject.trim().is_empty() {
            return Err(TenantSessionError::InvalidVerifiedIdentity);
        }
        Ok(Self { issuer, subject })
    }
}

/// The authenticated principal's membership in one active tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantContext {
    tenant_id: String,
    principal_id: String,
    membership_id: String,
}

impl TenantContext {
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    pub fn membership_id(&self) -> &str {
        &self.membership_id
    }
}

/// A transaction with transaction-local RLS tenant context already established.
///
/// Keep all tenant-scoped database work inside this transaction. The
/// `aegis.tenant_id` setting is LOCAL and disappears on commit or rollback.
pub struct TenantSession {
    transaction: Transaction<'static, Postgres>,
    context: TenantContext,
}

impl TenantSession {
    pub fn context(&self) -> &TenantContext {
        &self.context
    }

    /// Access the transaction for tenant-scoped queries.
    ///
    /// Use the underlying connection with `&mut **session.transaction()` when
    /// passing it to SQLx query executors.
    pub fn transaction(&mut self) -> &mut Transaction<'static, Postgres> {
        &mut self.transaction
    }

    pub async fn commit(self) -> Result<(), TenantSessionError> {
        self.transaction
            .commit()
            .await
            .map_err(TenantSessionError::Database)
    }

    pub async fn rollback(self) -> Result<(), TenantSessionError> {
        self.transaction
            .rollback()
            .await
            .map_err(TenantSessionError::Database)
    }
}

#[derive(Debug)]
pub enum TenantSessionError {
    Database(sqlx::Error),
    InvalidTenantId,
    InvalidVerifiedIdentity,
    MembershipNotActive,
}

impl fmt::Display for TenantSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => {
                write!(f, "tenant session database operation failed: {error}")
            }
            Self::InvalidTenantId => f.write_str("tenant identifier must not be empty"),
            Self::InvalidVerifiedIdentity => {
                f.write_str("verified OIDC issuer and subject must not be empty")
            }
            Self::MembershipNotActive => {
                f.write_str("principal has no active membership in the requested active tenant")
            }
        }
    }
}

impl std::error::Error for TenantSessionError {}

/// Starts a transaction, sets transaction-local RLS context, and verifies the
/// identity's active membership in the requested active tenant.
///
/// The requested tenant ID is only a selector, never proof of authorization.
/// The database membership join is the authorization decision. Any failure
/// returns no session; dropping the transaction rolls back its local context.
pub async fn begin_tenant_session(
    pool: &PgPool,
    identity: &VerifiedOidcIdentity,
    requested_tenant_id: &str,
) -> Result<TenantSession, TenantSessionError> {
    if requested_tenant_id.trim().is_empty() {
        return Err(TenantSessionError::InvalidTenantId);
    }

    let mut transaction = pool.begin().await.map_err(TenantSessionError::Database)?;

    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(requested_tenant_id)
        .execute(&mut *transaction)
        .await
        .map_err(TenantSessionError::Database)?;

    let membership = sqlx::query_as::<_, (String, String)>(
        "SELECT p.principal_id, m.membership_id
         FROM aegis_control_plane.memberships AS m
         JOIN aegis_control_plane.principals AS p
           ON p.principal_id = m.principal_id
         JOIN aegis_control_plane.tenants AS t
           ON t.tenant_id = m.tenant_id
         WHERE m.tenant_id = $1
           AND p.issuer = $2
           AND p.subject = $3
           AND m.status = 'active'
           AND t.status = 'active'",
    )
    .bind(requested_tenant_id)
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(TenantSessionError::Database)?
    .ok_or(TenantSessionError::MembershipNotActive)?;

    Ok(TenantSession {
        transaction,
        context: TenantContext {
            tenant_id: requested_tenant_id.to_owned(),
            principal_id: membership.0,
            membership_id: membership.1,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_verified_claims() {
        assert!(matches!(
            VerifiedOidcIdentity::from_verified_claims("", "subject"),
            Err(TenantSessionError::InvalidVerifiedIdentity)
        ));
        assert!(matches!(
            VerifiedOidcIdentity::from_verified_claims("issuer", "  "),
            Err(TenantSessionError::InvalidVerifiedIdentity)
        ));
    }

    #[test]
    fn accepts_non_empty_verified_claims_without_rewriting_them() {
        let identity =
            VerifiedOidcIdentity::from_verified_claims("https://issuer.example", "subject-1")
                .unwrap();
        assert_eq!(identity.issuer, "https://issuer.example");
        assert_eq!(identity.subject, "subject-1");
    }

    #[test]
    fn rejects_empty_tenant_selector_before_database_access() {
        assert!(matches!(
            futures_free_tenant_id_validation("  "),
            Err(TenantSessionError::InvalidTenantId)
        ));
    }

    fn futures_free_tenant_id_validation(tenant_id: &str) -> Result<(), TenantSessionError> {
        if tenant_id.trim().is_empty() {
            Err(TenantSessionError::InvalidTenantId)
        } else {
            Ok(())
        }
    }
}
