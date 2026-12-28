//! Exact SQLx decoding for PostgreSQL-issued Tenant Assertion v1 context.
//!
//! The SQL query that supplies these columns must project timestamps to exact
//! Unix-epoch microsecond text (for example,
//! `floor(extract(epoch FROM issued_at) * 1000000)::numeric::text`) and
//! `xid8` to decimal text. Do not use floating point, signed bigint casts,
//! JavaScript numbers, or lossy intermediate representations.
//!
//! This module only decodes a row. It does not issue challenges, start or pin
//! transactions, call fixture-only SQL functions, or establish provenance.
//! The caller must obtain the row from the protected production API while
//! retaining the same pinned connection and top-level transaction.

use snarg_pq_core::{
    challenge_v1::{ChallengeGenerationError, ChallengeMaterial},
    tenant_assertion_v1::{IssuedChallengeContext, TenantAssertionV1},
};
use sqlx::{Row, postgres::PgRow};

#[derive(Debug)]
struct InvalidIssuedChallengeRow(&'static str);

impl std::fmt::Display for InvalidIssuedChallengeRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for InvalidIssuedChallengeRow {}

fn parse_canonical_u64(value: &str, field: &'static str) -> Result<u64, InvalidIssuedChallengeRow> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(InvalidIssuedChallengeRow(field));
    }
    value
        .parse::<u64>()
        .map_err(|_| InvalidIssuedChallengeRow(field))
}

/// Decode exact DB-projected fields without converting through floating point
/// or a signed integer. The xid8 value remains decimal text until parsed as u64.
pub fn decode_issued_challenge_context(
    issued_at_micros: &str,
    expires_at_micros: &str,
    backend_pid: i32,
    transaction_id: &str,
) -> Result<IssuedChallengeContext, &'static str> {
    let issued = parse_canonical_u64(issued_at_micros, "invalid issued_at_micros")
        .map_err(|error| error.0)?;
    let expires = parse_canonical_u64(expires_at_micros, "invalid expires_at_micros")
        .map_err(|error| error.0)?;
    let xid8 = parse_canonical_u64(transaction_id, "invalid xid8 transaction_id")
        .map_err(|error| error.0)?;
    let pid = u32::try_from(backend_pid)
        .ok()
        .filter(|value| *value != 0)
        .ok_or("invalid backend_pid")?;

    IssuedChallengeContext::from_unix_micros(issued, expires, pid, xid8)
        .map_err(|_| "invalid database-issued challenge context")
}

/// Decode the named columns of a PostgreSQL row returned by the protected
/// issuance API. Keep the caller's transaction alive and pinned after this call.
pub fn decode_issued_challenge_row(row: &PgRow) -> Result<IssuedChallengeContext, sqlx::Error> {
    let issued: String = row.try_get("issued_at_micros")?;
    let expires: String = row.try_get("expires_at_micros")?;
    let pid: i32 = row.try_get("backend_pid")?;
    let xid8: String = row.try_get("transaction_id")?;

    decode_issued_challenge_context(&issued, &expires, pid, &xid8)
        .map_err(|message| sqlx::Error::Decode(Box::new(InvalidIssuedChallengeRow(message))))
}

/// Independently established identity and operation expectations for one
/// assertion exchange. These values must come from authenticated application
/// context, never from the untrusted assertion payload or broker response.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedTenantAssertion<'a> {
    pub tenant_id: &'a str,
    pub subject_id: &'a str,
    pub actor_type: i16,
    pub issuer: &'a str,
    pub audience: &'a str,
    pub operation_scope: &'a str,
}

/// A challenge issued by PostgreSQL on the caller's still-open transaction.
/// The raw nonce is available only through this object and is zeroized when
/// the object is dropped. The caller must keep the same transaction alive
/// through broker signing, verification, authority checks, and commit/rollback.
pub struct IssuedTenantAssertionChallenge {
    material: ChallengeMaterial,
    context: IssuedChallengeContext,
}

impl IssuedTenantAssertionChallenge {
    /// Exact 32-byte nonce to include in the broker-signed Tenant Assertion.
    /// Never log, persist, or send this value anywhere except the signer.
    pub fn nonce_bytes(&self) -> &[u8; 32] {
        self.material.nonce_bytes()
    }

    /// Database-derived timestamps, backend PID, and top-level xid8.
    pub fn context(&self) -> IssuedChallengeContext {
        self.context
    }

    /// Bind the exact nonce and PostgreSQL transaction context into a v1
    /// assertion. This overwrites all four transaction-bound fields so callers
    /// cannot accidentally sign caller-selected PID, xid8, timestamps, or nonce.
    pub fn bind_assertion(
        &self,
        assertion: &mut TenantAssertionV1,
    ) -> Result<(), snarg_pq_core::tenant_assertion_v1::AssertionError> {
        assertion.bind_issued_challenge(self.context, &self.material)
    }
}

/// Errors while creating a database-bound challenge.
#[derive(Debug)]
pub enum TenantAssertionApiError {
    ChallengeGeneration(ChallengeGenerationError),
    Database(sqlx::Error),
    InvalidExpectation(&'static str),
}

impl std::fmt::Display for TenantAssertionApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ChallengeGeneration(error) => write!(f, "{error}"),
            Self::Database(_) => f.write_str("PostgreSQL challenge issuance failed"),
            Self::InvalidExpectation(field) => {
                write!(
                    f,
                    "invalid independently established Tenant Assertion field: {field}"
                )
            }
        }
    }
}

impl std::error::Error for TenantAssertionApiError {}

impl From<ChallengeGenerationError> for TenantAssertionApiError {
    fn from(error: ChallengeGenerationError) -> Self {
        Self::ChallengeGeneration(error)
    }
}

impl From<sqlx::Error> for TenantAssertionApiError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// Generate nonce material and issue its digest through PostgreSQL on the
/// caller's existing explicit transaction. This function never acquires a
/// pool connection, commits, retries, or returns raw database key material.
pub async fn issue_tenant_assertion_challenge(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    expected: &ExpectedTenantAssertion<'_>,
) -> Result<IssuedTenantAssertionChallenge, TenantAssertionApiError> {
    for (field, value, max_bytes) in [
        ("tenant_id", expected.tenant_id, 128),
        ("subject_id", expected.subject_id, 256),
        ("issuer", expected.issuer, 128),
        ("audience", expected.audience, 128),
        ("operation_scope", expected.operation_scope, 128),
    ] {
        if value.is_empty() || value.len() > max_bytes || value.as_bytes().contains(&0) {
            return Err(TenantAssertionApiError::InvalidExpectation(field));
        }
    }
    if !(1..=3).contains(&expected.actor_type) {
        return Err(TenantAssertionApiError::InvalidExpectation("actor_type"));
    }

    let material = ChallengeMaterial::generate()?;
    let row = sqlx::query(
        "SELECT floor(extract(epoch FROM issued_at) * 1000000)::numeric::text AS issued_at_micros, \
                floor(extract(epoch FROM expires_at) * 1000000)::numeric::text AS expires_at_micros, \
                backend_pid, transaction_id \
         FROM snarg_identity.issue_tenant_assertion_challenge($1, $2, $3, $4)",
    )
    .bind(material.digest().as_slice())
    .bind(expected.issuer)
    .bind(expected.audience)
    .bind(expected.operation_scope)
    .fetch_one(&mut **tx)
    .await?;

    let context = decode_issued_challenge_row(&row).map_err(TenantAssertionApiError::Database)?;
    Ok(IssuedTenantAssertionChallenge { material, context })
}

/// Minimal authenticated result returned by the protected PostgreSQL verifier.
/// It contains no raw nonce or trust-anchor public-key bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedTenantAssertion {
    pub consumed_challenge_id: i64,
    pub trust_anchor_id: i64,
    pub trust_anchor_record_version: i64,
    pub tenant_id: String,
    pub subject_id: String,
    pub actor_type: i16,
    pub membership_version: u64,
    pub decision_id: Vec<u8>,
    pub nonce_sha256: Vec<u8>,
    pub verified_at: String,
}

/// Authenticate the exact signed payload, consume its challenge, and persist a
/// verifier-owned binding for the current backend and top-level transaction. The caller must pass the same transaction used
/// by `issue_tenant_assertion_challenge`; this function never uses the pool.
pub async fn verify_and_consume_tenant_assertion_v1(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payload: &[u8],
    signature: &[u8],
    expected: &ExpectedTenantAssertion<'_>,
) -> Result<VerifiedTenantAssertion, sqlx::Error> {
    let row = sqlx::query(
        "SELECT consumed_challenge_id, trust_anchor_id, trust_anchor_record_version, \
                tenant_id, subject_id, actor_type, membership_version, decision_id, \
                nonce_sha256, verified_at::text AS verified_at \
         FROM snarg_identity.verify_and_bind_tenant_assertion_v1( \
             $1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(payload)
    .bind(signature)
    .bind(expected.tenant_id)
    .bind(expected.subject_id)
    .bind(expected.actor_type)
    .bind(expected.issuer)
    .bind(expected.audience)
    .bind(expected.operation_scope)
    .fetch_one(&mut **tx)
    .await?;

    let membership_version: String = row.try_get("membership_version")?;
    let membership_version = parse_canonical_u64(&membership_version, "invalid membership_version")
        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?;
    let decision_id: Vec<u8> = row.try_get("decision_id")?;
    let nonce_sha256: Vec<u8> = row.try_get("nonce_sha256")?;
    if decision_id.len() != 16 || nonce_sha256.len() != 32 {
        return Err(sqlx::Error::Decode(Box::new(InvalidIssuedChallengeRow(
            "invalid verified evidence byte length",
        ))));
    }

    Ok(VerifiedTenantAssertion {
        consumed_challenge_id: row.try_get("consumed_challenge_id")?,
        trust_anchor_id: row.try_get("trust_anchor_id")?,
        trust_anchor_record_version: row.try_get("trust_anchor_record_version")?,
        tenant_id: row.try_get("tenant_id")?,
        subject_id: row.try_get("subject_id")?,
        actor_type: row.try_get("actor_type")?,
        membership_version,
        decision_id,
        nonce_sha256,
        verified_at: row.try_get("verified_at")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUED: &str = "1800000000900000";
    const EXPIRES: &str = "1800000060900000";

    #[test]
    fn decodes_microseconds_and_xid8_above_signed_bigint_max() {
        let context =
            decode_issued_challenge_context(ISSUED, EXPIRES, 4242, "18446744073709551615").unwrap();

        assert_eq!(context.issued_at, 1_800_000_000);
        assert_eq!(context.expires_at, 1_800_000_060);
        assert_eq!(context.backend_pid, 4242);
        assert_eq!(context.transaction_id, u64::MAX);
    }

    #[test]
    fn accepts_exact_sixty_second_window_and_preserves_fractional_endpoints() {
        let context = decode_issued_challenge_context(
            "1800000000123456",
            "1800000060123456",
            1,
            "9223372036854775815",
        )
        .unwrap();
        assert_eq!(context.expires_at - context.issued_at, 60);
        assert_eq!(context.transaction_id, 9_223_372_036_854_775_815);
    }

    #[test]
    fn rejects_noncanonical_or_overflowing_decimal_values() {
        for value in ["", "-1", "+1", " 1", "01", "18446744073709551616"] {
            assert!(decode_issued_challenge_context(value, EXPIRES, 4242, "1").is_err());
            assert!(decode_issued_challenge_context(ISSUED, EXPIRES, 4242, value).is_err());
        }
    }

    #[test]
    fn rejects_invalid_pid_and_challenge_windows() {
        assert!(decode_issued_challenge_context(ISSUED, EXPIRES, 0, "1").is_err());
        assert!(decode_issued_challenge_context(ISSUED, EXPIRES, -1, "1").is_err());
        assert!(decode_issued_challenge_context(ISSUED, ISSUED, 4242, "1").is_err());
        assert!(decode_issued_challenge_context(ISSUED, "1800000060900001", 4242, "1").is_err());
    }
}


/// Decision returned by the transaction-bound production authority API.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantAuthorizationDecision {
    pub allowed: bool,
    pub reason_code: String,
    pub decision_uuid: String,
    pub authorization_epoch: i64,
    pub catalogue_version: i64,
}

/// Request one authorization decision on the caller's existing pinned
/// transaction. The caller must perform any protected SQL operation using
/// this same transaction and must commit/rollback it as one unit. This helper
/// never acquires a pool connection, commits, retries, or accepts tenant or
/// actor identity from the caller.
pub async fn authorize_current_operation(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    resource_key: &str,
    action_key: &str,
    correlation_id: &str,
    request_id: Option<&str>,
) -> Result<TenantAuthorizationDecision, sqlx::Error> {
    let row = sqlx::query(
        "SELECT allowed, reason_code, decision_uuid::text AS decision_uuid, \
                authorization_epoch, catalogue_version \
           FROM snarg_control.authorize_current_operation_v1($1, $2, $3::uuid, $4)",
    )
    .bind(resource_key)
    .bind(action_key)
    .bind(correlation_id)
    .bind(request_id)
    .fetch_one(&mut **tx)
    .await?;

    use sqlx::Row;
    Ok(TenantAuthorizationDecision {
        allowed: row.try_get("allowed")?,
        reason_code: row.try_get("reason_code")?,
        decision_uuid: row.try_get("decision_uuid")?,
        authorization_epoch: row.try_get("authorization_epoch")?,
        catalogue_version: row.try_get("catalogue_version")?,
    })
}
