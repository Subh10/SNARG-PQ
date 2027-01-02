use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, types::Json as SqlJson};
use uuid::Uuid;

use crate::{
    AppState,
    tenant_assertion::{
        ExpectedTenantAssertion, issue_tenant_assertion_challenge,
        verify_and_consume_tenant_assertion_v1,
    },
};
use snarg_pq_core::tenant_assertion_v1::TenantAssertionV1;
use snarg_pq_identity::{
    federation::OidcTrustPolicy,
    oidc_jwks::OidcJwksVerifier,
};

use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, types::Json as SqlJson};
use uuid::Uuid;

use crate::{
    AppState,
    tenant_assertion::{
        ExpectedTenantAssertion, issue_tenant_assertion_challenge,
        verify_and_consume_tenant_assertion_v1,
    },
};
use snarg_pq_core::tenant_assertion_v1::TenantAssertionV1;

#[derive(Clone)]
pub struct SecurityApiConfig {
    pub oidc_issuer: String,
    pub oidc_audience: String,
    pub oidc_jwks_url: String,
    pub assertion_audience: String,
    pub assertion_key_id: String,
    pub assertion_broker_url: String,
    pub assertion_broker_token: String,
}

impl SecurityApiConfig {
    pub fn from_env() -> Result<Self, String> {
        fn required(name: &str) -> Result<String, String> {
            let value = std::env::var(name).map_err(|_| format!("{name} must be configured"))?;
            if value.trim().is_empty() {
                return Err(format!("{name} must not be empty"));
            }
            Ok(value)
        }
        let config = Self {
            oidc_issuer: required("SNARG_PQ_OIDC_ISSUER")?,
            oidc_audience: required("SNARG_PQ_OIDC_AUDIENCE")?,
            oidc_jwks_url: required("SNARG_PQ_OIDC_JWKS_URL")?,
            assertion_audience: required("SNARG_PQ_ASSERTION_AUDIENCE")?,
            assertion_key_id: required("SNARG_PQ_ASSERTION_KEY_ID")?,
            assertion_broker_url: required("SNARG_PQ_ASSERTION_BROKER_URL")?,
            assertion_broker_token: required("SNARG_PQ_ASSERTION_BROKER_TOKEN")?,
        };
        if !config.oidc_issuer.starts_with("https://")
            || !config.oidc_jwks_url.starts_with("https://")
            || !config.assertion_broker_url.starts_with("https://")
            || config.oidc_issuer.len() > 128
            || config.assertion_audience.is_empty()
            || config.assertion_audience.len() > 128
            || config.assertion_key_id.is_empty()
            || config.assertion_key_id.len() > 64
            || !config
                .assertion_key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            || config.assertion_broker_token.is_empty()
        {
            return Err("OIDC issuer, JWKS, and OpenBao must use HTTPS; Tenant Assertion fields must fit v1 bounds".into());
        }
        Ok(config)
    }
}

#[derive(Debug)]
struct CallerIdentity {
    tenant_id: String,
    subject_id: String,
    actor_type: i16,
    issuer: String,
    membership_version: u64,
}

struct OidcClaims {
    iss: String,
    sub: String,
    exp: u64,
    tenant_id: String,
    actor_type: String,
    // The trusted SNARG identity issuer must publish the current membership
    // version as a signed decimal-string claim.
    membership_version: String,
}

#[derive(Deserialize)]
struct BrokerSignResponse {
    signature_base64: String,
}

#[derive(Clone)]
pub(crate) struct IdentityVerifier {
    config: SecurityApiConfig,
    http: reqwest::Client,
    oidc_verifier: OidcJwksVerifier,
}

impl IdentityVerifier {
    fn new(config: SecurityApiConfig) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(3))
            .build()
            .map_err(|_| "failed to initialize HTTPS client".to_owned())?;
        let policy = OidcTrustPolicy {
            issuer: config.oidc_issuer.clone(),
            audience: config.oidc_audience.clone(),
            allowed_clock_skew_seconds: 30,
            maximum_token_age_seconds: 300,
            // This API accepts bearer access tokens, not an interactive
            // authorization-code callback with a request-bound nonce.
            require_nonce: false,
        };
        let oidc_verifier = OidcJwksVerifier::new(policy, &config.oidc_jwks_url)
            .map_err(|_| "invalid OIDC verifier configuration".to_owned())?;
        Ok(Self { config, http, oidc_verifier })
    }

    async fn verify_bearer(&self, headers: &HeaderMap) -> Result<(CallerIdentity, String), ()> {
        let authorization = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(())?;
        let token = authorization.strip_prefix("Bearer ").ok_or(())?;
        if token.is_empty() {
            return Err(());
        }
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ())?
            .as_secs();
        let now_unix = i64::try_from(now_unix).map_err(|_| ())?;
        // All custom identity claims are returned only after the shared
        // verifier has validated the RS256 signature and registered claims.
        let verified = self.oidc_verifier.verify(token, None, now_unix).await.map_err(|_| ())?;
        let claims = OidcClaims {
            iss: verified.issuer,
            sub: verified.subject,
            exp: u64::try_from(verified.expires_at).map_err(|_| ())?,
            tenant_id: verified.tenant_id.ok_or(())?,
            actor_type: verified.actor_type.ok_or(())?,
            membership_version: verified.membership_version.ok_or(())?,
        };
        let caller = caller_identity_from_claims(claims, &self.config.oidc_issuer)?;
        Ok((caller, token.to_owned()))
    }
}

fn caller_identity_from_claims(
    claims: OidcClaims,
    expected_issuer: &str,
) -> Result<CallerIdentity, ()> {
    if claims.iss != expected_issuer
        || claims.sub.is_empty()
        || claims.sub.len() > 256
        || claims.sub.as_bytes().contains(&0)
        || claims.tenant_id.is_empty()
        || claims.tenant_id.len() > 128
        || !claims
            .tenant_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        || claims.exp == 0
    {
        return Err(());
    }
    let actor_type = match claims.actor_type.as_str() {
        "human" => 1,
        "service" => 2,
        "worker" => 3,
        _ => return Err(()),
    };
    let membership_version = parse_canonical_u64(&claims.membership_version).ok_or(())?;
    if membership_version == 0 {
        return Err(());
    }
    Ok(CallerIdentity {
        tenant_id: claims.tenant_id,
        subject_id: claims.sub,
        actor_type,
        issuer: claims.iss,
        membership_version,
    })
}

fn parse_canonical_u64(value: &str) -> Option<u64> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse().ok()
}

async fn request_tenant_assertion_signature(
    config: &SecurityApiConfig,
    http: &reqwest::Client,
    user_token: &str,
    payload: &[u8],
) -> Result<Vec<u8>, ()> {
    let url = format!(
        "{}/v1/sign-tenant-assertion",
        config.assertion_broker_url.trim_end_matches('/')
    );
    let response = http
        .post(url)
        .bearer_auth(&config.assertion_broker_token)
        .json(&json!({
            "user_token": user_token,
            "payload_base64": STANDARD.encode(payload)
        }))
        .send()
        .await
        .map_err(|_| ())?
        .error_for_status()
        .map_err(|_| ())?
        .json::<BrokerSignResponse>()
        .await
        .map_err(|_| ())?;
    let signature = STANDARD.decode(response.signature_base64).map_err(|_| ())?;
    if signature.len() != 64 {
        return Err(());
    }
    Ok(signature)
}

async fn verify_request_identity(
    pool: &PgPool,
    verifier: &IdentityVerifier,
    config: &SecurityApiConfig,
    headers: &HeaderMap,
    operation_scope: &str,
) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, CallerIdentity), StatusCode> {
    let (caller, user_token) = verifier
        .verify_bearer(headers)
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let expected = ExpectedTenantAssertion {
        tenant_id: &caller.tenant_id,
        subject_id: &caller.subject_id,
        actor_type: caller.actor_type,
        issuer: &caller.issuer,
        audience: &config.assertion_audience,
        operation_scope,
    };
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    // Lock the registered trust anchor before challenge issuance, preserving
    // the protocol's trust-anchor -> challenge -> authority lock order.
    let _: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key
           FROM snarg_identity.resolve_trusted_tenant_assertion_anchor($1, $2, $3)",
    )
    .bind(&caller.issuer)
    .bind(&config.assertion_key_id)
    .bind(&config.assertion_audience)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let challenge = issue_tenant_assertion_challenge(&mut tx, &expected)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let mut assertion = TenantAssertionV1 {
        tenant_id: caller.tenant_id.clone(),
        subject_id: caller.subject_id.clone(),
        actor_type: caller.actor_type as u8,
        issuer: caller.issuer.clone(),
        audience: config.assertion_audience.clone(),
        key_id: config.assertion_key_id.clone(),
        operation_scope: operation_scope.to_owned(),
        issued_at: 0,
        expires_at: 0,
        backend_pid: 0,
        transaction_id: 0,
        nonce: [0; 32],
        membership_version: caller.membership_version,
        decision_id: *Uuid::new_v4().as_bytes(),
    };
    challenge
        .bind_assertion(&mut assertion)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let payload = assertion.encode().map_err(|_| StatusCode::UNAUTHORIZED)?;
    let signature =
        request_tenant_assertion_signature(config, &verifier.http, &user_token, &payload)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    verify_and_consume_tenant_assertion_v1(&mut tx, &payload, &signature, &expected)
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok((tx, caller))
}

#[derive(Deserialize)]
pub struct CreateSecurityAssetRequest {
    pub asset_type: String,
    pub asset_name: String,
    pub external_identifier: String,
    pub metadata: Value,
    pub correlation_id: String,
    pub request_id: Option<String>,
}

#[derive(Deserialize)]
pub struct ReadSecurityAssetQuery {
    pub correlation_id: String,
    pub request_id: Option<String>,
}

pub(crate) async fn create_security_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateSecurityAssetRequest>,
) -> impl IntoResponse {
    let (Some(pool), Some(verifier), Some(config)) = (
        state.pool.as_ref(),
        state.identity_verifier.as_ref(),
        state.security_config.as_ref(),
    ) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"security_api_unavailable"})),
        );
    };
    let correlation_id = match Uuid::parse_str(&request.correlation_id) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"invalid_correlation_id"})),
            );
        }
    };
    let (mut tx, _caller) =
        match verify_request_identity(pool, verifier, config, &headers, "security.assets.create")
            .await
        {
            Ok(value) => value,
            Err(status) => {
                return (
                    status,
                    Json(json!({"error":"identity_verification_failed"})),
                );
            }
        };
    let result: Result<(bool, String, Option<String>, String), sqlx::Error> = sqlx::query_as(
        "SELECT allowed, reason_code, asset_id::text AS asset_id, decision_uuid::text AS decision_uuid
           FROM snarg_app.create_security_asset_v1($1, $2, $3, $4, $5, $6)"
    )
    .bind(&request.asset_type)
    .bind(&request.asset_name)
    .bind(&request.external_identifier)
    .bind(SqlJson(request.metadata))
    .bind(correlation_id)
    .bind(request.request_id.as_deref())
    .fetch_one(&mut *tx)
    .await;
    match result {
        Ok((allowed, reason, asset_id, decision_id)) => {
            if tx.commit().await.is_err() {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error":"transaction_commit_failed"})),
                );
            }
            if !allowed {
                return (
                    StatusCode::FORBIDDEN,
                    Json(
                        json!({"error":"permission_denied","reason_code":reason,"decision_id":Some(decision_id)}),
                    ),
                );
            }
            (
                StatusCode::CREATED,
                Json(json!({"asset_id":asset_id,"decision_id":decision_id})),
            )
        }
        Err(_) => {
            let _ = tx.rollback().await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error":"protected_asset_write_failed"})),
            )
        }
    }
}

pub(crate) async fn get_security_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    Query(query): Query<ReadSecurityAssetQuery>,
) -> impl IntoResponse {
    let (Some(pool), Some(verifier), Some(config)) = (
        state.pool.as_ref(),
        state.identity_verifier.as_ref(),
        state.security_config.as_ref(),
    ) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"security_api_unavailable"})),
        );
    };
    let asset_id = match Uuid::parse_str(&asset_id) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"invalid_asset_id"})),
            );
        }
    };
    let correlation_id = match Uuid::parse_str(&query.correlation_id) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"invalid_correlation_id"})),
            );
        }
    };
    let (mut tx, _caller) =
        match verify_request_identity(pool, verifier, config, &headers, "security.assets.read")
            .await
        {
            Ok(value) => value,
            Err(status) => {
                return (
                    status,
                    Json(json!({"error":"identity_verification_failed"})),
                );
            }
        };
    type SecurityAssetReadRow = (
        bool,
        String,
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    );
    let result: Result<SecurityAssetReadRow, sqlx::Error> = sqlx::query_as(
        "SELECT allowed, reason_code, found, asset_id::text AS asset_id,
                asset_type, asset_name, external_identifier, metadata::text AS metadata,
                created_at::text AS created_at, decision_uuid::text AS decision_uuid
           FROM snarg_app.get_security_asset_v1($1, $2, $3)",
    )
    .bind(asset_id)
    .bind(correlation_id)
    .bind(query.request_id.as_deref())
    .fetch_one(&mut *tx)
    .await;
    match result {
        Ok((
            allowed,
            reason,
            found,
            asset_id,
            asset_type,
            asset_name,
            external_identifier,
            metadata,
            created_at,
            decision_id,
        )) => {
            if tx.commit().await.is_err() {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error":"transaction_commit_failed"})),
                );
            }
            if !allowed {
                return (
                    StatusCode::FORBIDDEN,
                    Json(
                        json!({"error":"permission_denied","reason_code":reason,"decision_id":Some(decision_id)}),
                    ),
                );
            }
            if !found {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({"error":"asset_not_found","decision_id":decision_id})),
                );
            }
            (
                StatusCode::OK,
                Json(json!({
                    "asset_id": asset_id,
                    "asset_type": asset_type,
                    "asset_name": asset_name,
                    "external_identifier": external_identifier,
                    "metadata": metadata.and_then(|value| serde_json::from_str::<Value>(&value).ok()),
                    "created_at": created_at,
                    "decision_id": decision_id
                })),
            )
        }
        Err(_) => {
            let _ = tx.rollback().await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error":"protected_asset_read_failed"})),
            )
        }
    }
}

pub(crate) fn verifier(config: SecurityApiConfig) -> Result<IdentityVerifier, String> {
    IdentityVerifier::new(config)
}

#[cfg(test)]
mod identity_claim_tests {
    use super::*;

    fn claims() -> OidcClaims {
        OidcClaims {
            iss: "https://identity.example".into(),
            sub: "user-123".into(),
            exp: 1_900_000_000,
            tenant_id: "tenant-a".into(),
            actor_type: "human".into(),
            membership_version: "7".into(),
        }
    }

    #[test]
    fn accepts_valid_human_service_and_worker_claims() {
        for (actor, expected) in [("human", 1), ("service", 2), ("worker", 3)] {
            let mut value = claims();
            value.actor_type = actor.into();
            let caller = caller_identity_from_claims(value, "https://identity.example").unwrap();
            assert_eq!(caller.actor_type, expected);
            assert_eq!(caller.membership_version, 7);
            assert_eq!(caller.tenant_id, "tenant-a");
        }
    }

    #[test]
    fn rejects_issuer_subject_tenant_and_actor_type_mismatches() {
        let mut value = claims();
        value.iss = "https://attacker.example".into();
        assert!(caller_identity_from_claims(value, "https://identity.example").is_err());

        let mut value = claims();
        value.sub.clear();
        assert!(caller_identity_from_claims(value, "https://identity.example").is_err());

        let mut value = claims();
        value.tenant_id = "tenant/a".into();
        assert!(caller_identity_from_claims(value, "https://identity.example").is_err());

        let mut value = claims();
        value.actor_type = "administrator".into();
        assert!(caller_identity_from_claims(value, "https://identity.example").is_err());
    }

    #[test]
    fn rejects_zero_noncanonical_and_overflow_membership_versions() {
        for version in ["", "0", "00", "07", "+7", "-1", "18446744073709551616"] {
            let mut value = claims();
            value.membership_version = version.into();
            assert!(
                caller_identity_from_claims(value, "https://identity.example").is_err(),
                "accepted invalid membership version {version:?}"
            );
        }
    }
}
