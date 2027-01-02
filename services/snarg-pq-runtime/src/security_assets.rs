use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tokio::time::Instant;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse},
};

const MAX_OIDC_TOKEN_BYTES: usize = 65_536;
const MAX_JWKS_BYTES: usize = 1_048_576;
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const JWKS_UNKNOWN_KID_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Default)]
struct JwksCache {
    bytes: Option<Vec<u8>>,
    expires_at: Option<Instant>,
    last_unknown_kid_refresh: Option<Instant>,
}

fn acceptable_rs256_key(jwk: &jsonwebtoken::jwk::Jwk) -> bool {
    matches!(&jwk.algorithm, AlgorithmParameters::RSA(_))
        && matches!(
            &jwk.common.public_key_use,
            None | Some(PublicKeyUse::Signature)
        )
        && matches!(&jwk.common.key_algorithm, None | Some(KeyAlgorithm::RS256))
        && jwk
            .common
            .key_operations
            .as_ref()
            .is_none_or(|ops| ops.contains(&KeyOperations::Verify))
}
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

#[derive(Deserialize)]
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
    jwks_cache: Arc<Mutex<JwksCache>>,
}

impl IdentityVerifier {
    fn new(config: SecurityApiConfig) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(3))
            .build()?;
        Ok(Self {
            config,
            http,
            jwks_cache: Arc::new(Mutex::new(JwksCache::default())),
        })
    }

    async fn verify_bearer(&self, headers: &HeaderMap) -> Result<(CallerIdentity, String), ()> {
        let authorization = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(())?;
        let token = authorization.strip_prefix("Bearer ").ok_or(())?;
        if token.is_empty() || token.len() > MAX_OIDC_TOKEN_BYTES {
            return Err(());
        }

        let header = decode_header(token).map_err(|_| ())?;
        if header.alg != Algorithm::RS256 {
            return Err(());
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or(())?;
        let jwks_bytes = self.jwks_for_kid(kid).await?;
        let jwks: JwkSet = serde_json::from_slice(&jwks_bytes).map_err(|_| ())?;
        let jwk = jwks.find(kid).ok_or(())?;
        if !acceptable_rs256_key(jwk) {
            return Err(());
        }
        let key = DecodingKey::from_jwk(jwk).map_err(|_| ())?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.algorithms = vec![Algorithm::RS256];
        validation.set_issuer(&[self.config.oidc_issuer.as_str()]);
        validation.set_audience(&[self.config.oidc_audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        validation.validate_exp = true;
        let decoded_token = decode::<OidcClaims>(token, &key, &validation).map_err(|_| ())?;
        let caller = caller_identity_from_claims(decoded_token.claims, &self.config.oidc_issuer)?;
        Ok((caller, token.to_owned()))
    }

    async fn jwks_for_kid(&self, kid: &str) -> Result<Vec<u8>, ()> {
        let mut cache = self.jwks_cache.lock().await;
        let now = Instant::now();
        let fresh = cache.expires_at.is_some_and(|expiry| expiry > now);
        if fresh {
            let bytes = cache.bytes.as_ref().ok_or(())?;
            let jwks: JwkSet = serde_json::from_slice(bytes).map_err(|_| ())?;
            if jwks.find(kid).is_some() {
                return Ok(bytes.clone());
            }
            if cache
                .last_unknown_kid_refresh
                .is_some_and(|last| now.duration_since(last) < JWKS_UNKNOWN_KID_COOLDOWN)
            {
                return Ok(bytes.clone());
            }
            // Consume the cooldown before I/O, including failed refreshes.
            cache.last_unknown_kid_refresh = Some(now);
        }

        let mut response = self
            .http
            .get(&self.config.oidc_jwks_url)
            .send()
            .await
            .map_err(|_| ())?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|n| n > MAX_JWKS_BYTES as u64)
        {
            return Err(());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if bytes.len().saturating_add(chunk.len()) > MAX_JWKS_BYTES {
                return Err(());
            }
            bytes.extend_from_slice(&chunk);
        }
        let parsed: JwkSet = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if parsed.find(kid).is_none() {
            return Err(());
        }
        cache.bytes = Some(bytes.clone());
        cache.expires_at = Some(Instant::now() + JWKS_CACHE_TTL);
        if !fresh {
            cache.last_unknown_kid_refresh = None;
        }
        Ok(bytes)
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

pub(crate) fn verifier(config: SecurityApiConfig) -> Result<IdentityVerifier, reqwest::Error> {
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
