use std::{net::SocketAddr, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::IntoResponse,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;

use snarg_pq_core::tenant_assertion_v1::{DOMAIN, TenantAssertionV1};

#[derive(Clone)]
pub struct BrokerConfig {
    pub bind_addr: SocketAddr,
    pub oidc_issuer: String,
    pub oidc_audience: String,
    pub oidc_jwks_url: String,
    pub assertion_audience: String,
    pub assertion_key_id: String,
    pub assertion_key_version: u32,
    pub openbao_addr: String,
    pub openbao_token: String,
    pub openbao_transit_key: String,
    pub broker_service_token: String,
}

impl BrokerConfig {
    pub fn from_env() -> Result<Self, String> {
        fn required(name: &str) -> Result<String, String> {
            let value = std::env::var(name).map_err(|_| format!("{name} must be configured"))?;
            if value.trim().is_empty() {
                return Err(format!("{name} must not be empty"));
            }
            Ok(value)
        }
        let config = Self {
            bind_addr: std::env::var("SNARG_PQ_BROKER_BIND_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:8081".into())
                .parse()
                .map_err(|_| "SNARG_PQ_BROKER_BIND_ADDR must be a socket address")?,
            oidc_issuer: required("SNARG_PQ_OIDC_ISSUER")?,
            oidc_audience: required("SNARG_PQ_OIDC_AUDIENCE")?,
            oidc_jwks_url: required("SNARG_PQ_OIDC_JWKS_URL")?,
            assertion_audience: required("SNARG_PQ_ASSERTION_AUDIENCE")?,
            assertion_key_id: required("SNARG_PQ_ASSERTION_KEY_ID")?,
            assertion_key_version: required("SNARG_PQ_ASSERTION_KEY_VERSION")?
                .parse::<u32>()
                .map_err(|_| "SNARG_PQ_ASSERTION_KEY_VERSION must be a positive integer")?,
            openbao_addr: required("SNARG_PQ_OPENBAO_ADDR")?,
            openbao_token: required("SNARG_PQ_OPENBAO_TOKEN")?,
            openbao_transit_key: required("SNARG_PQ_OPENBAO_TRANSIT_KEY")?,
            broker_service_token: required("SNARG_PQ_BROKER_SERVICE_TOKEN")?,
        };
        if config.assertion_key_version == 0
            || !config.oidc_issuer.starts_with("https://")
            || !config.oidc_jwks_url.starts_with("https://")
            || !config.openbao_addr.starts_with("https://")
            || config.oidc_issuer.len() > 128
            || config.assertion_audience.is_empty()
            || config.assertion_audience.len() > 128
            || config.assertion_key_id.is_empty()
            || config.assertion_key_id.len() > 64
            || !config
                .assertion_key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            || !config
                .openbao_transit_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("OIDC/OpenBao endpoints must use HTTPS and assertion configuration must fit v1 bounds".into());
        }
        Ok(config)
    }
}

#[derive(Clone)]
struct BrokerState {
    config: BrokerConfig,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct SignRequest {
    user_token: String,
    payload_base64: String,
}

#[derive(Serialize)]
struct SignResponse {
    signature_base64: String,
}

#[derive(Deserialize)]
struct OidcClaims {
    iss: String,
    sub: String,
    exp: u64,
    tenant_id: String,
    actor_type: String,
    membership_version: String,
}

#[derive(Deserialize)]
struct TransitSignResponse {
    data: TransitSignData,
}
#[derive(Deserialize)]
struct TransitSignData {
    signature: String,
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

async fn validate_user_token(state: &BrokerState, token: &str) -> Result<OidcClaims, ()> {
    if token.is_empty() || token.len() > 16_384 {
        return Err(());
    }
    let header = decode_header(token).map_err(|_| ())?;
    let kid = header.kid.as_deref().ok_or(())?;
    if matches!(
        header.alg,
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
    ) {
        return Err(());
    }
    let jwks: JwkSet = state
        .http
        .get(&state.config.oidc_jwks_url)
        .send()
        .await
        .map_err(|_| ())?
        .error_for_status()
        .map_err(|_| ())?
        .json()
        .await
        .map_err(|_| ())?;
    let jwk = jwks.find(kid).ok_or(())?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| ())?;
    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[state.config.oidc_issuer.as_str()]);
    validation.set_audience(&[state.config.oidc_audience.as_str()]);
    validation.set_required_spec_claims(&["exp", "iss", "sub"]);
    validation.validate_exp = true;
    let claims = decode::<OidcClaims>(token, &key, &validation)
        .map_err(|_| ())?
        .claims;
    validate_identity_claims(claims, &state.config.oidc_issuer)
}

fn validate_identity_claims(claims: OidcClaims, expected_issuer: &str) -> Result<OidcClaims, ()> {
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
        || parse_canonical_u64(&claims.membership_version).is_none_or(|value| value == 0)
        || !matches!(claims.actor_type.as_str(), "human" | "service" | "worker")
    {
        return Err(());
    }
    Ok(claims)
}

async fn sign_with_openbao(state: &BrokerState, payload: &[u8]) -> Result<Vec<u8>, ()> {
    let mut message = Vec::with_capacity(DOMAIN.len() + payload.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(payload);
    let url = format!(
        "{}/v1/transit/sign/{}",
        state.config.openbao_addr.trim_end_matches('/'),
        state.config.openbao_transit_key
    );
    let response = state
        .http
        .post(url)
        .bearer_auth(&state.config.openbao_token)
        .json(&json!({"input": STANDARD.encode(message)}))
        .send()
        .await
        .map_err(|_| ())?
        .error_for_status()
        .map_err(|_| ())?
        .json::<TransitSignResponse>()
        .await
        .map_err(|_| ())?;
    let mut parts = response.data.signature.splitn(3, ':');
    if parts.next() != Some("vault") {
        return Err(());
    }
    let version = parts
        .next()
        .and_then(|value| value.strip_prefix('v'))
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or(())?;
    if version != state.config.assertion_key_version {
        return Err(());
    }
    let encoded = parts.next().ok_or(())?;
    let signature = STANDARD.decode(encoded).map_err(|_| ())?;
    if signature.len() != 64 {
        return Err(());
    }
    Ok(signature)
}

async fn sign_tenant_assertion(
    State(state): State<BrokerState>,
    headers: HeaderMap,
    Json(request): Json<SignRequest>,
) -> impl IntoResponse {
    let expected_auth = format!("Bearer {}", state.config.broker_service_token);
    let provided_auth = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !bool::from(provided_auth.as_bytes().ct_eq(expected_auth.as_bytes())) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"broker_authentication_failed"})),
        );
    }
    if request.user_token.len() > 16_384 || request.payload_base64.len() > 16_384 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"request_too_large"})),
        );
    }
    let claims = match validate_user_token(&state, &request.user_token).await {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error":"identity_token_invalid"})),
            );
        }
    };
    let payload = match STANDARD.decode(&request.payload_base64) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"assertion_payload_invalid"})),
            );
        }
    };
    let assertion = match TenantAssertionV1::decode(&payload) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"assertion_payload_invalid"})),
            );
        }
    };
    let actor_type = match claims.actor_type.as_str() {
        "human" => 1,
        "service" => 2,
        "worker" => 3,
        _ => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error":"actor_type_not_allowed"})),
            );
        }
    };
    let membership_version = parse_canonical_u64(&claims.membership_version).unwrap_or(0);
    let allowed_scope = matches!(
        assertion.operation_scope.as_str(),
        "security.assets.create" | "security.assets.read"
    );
    if assertion.tenant_id != claims.tenant_id
        || assertion.subject_id != claims.sub
        || assertion.actor_type != actor_type
        || assertion.issuer != claims.iss
        || assertion.audience != state.config.assertion_audience
        || assertion.key_id != state.config.assertion_key_id
        || assertion.membership_version != membership_version
        || !allowed_scope
        || assertion.issued_at == 0
        || assertion.backend_pid == 0
        || assertion.transaction_id == 0
        || assertion.nonce == [0; 32]
        || assertion.decision_id == [0; 16]
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"assertion_claims_not_bound_to_verified_identity"})),
        );
    }
    match sign_with_openbao(&state, &payload).await {
        Ok(signature) => (
            StatusCode::OK,
            Json(json!(SignResponse {
                signature_base64: STANDARD.encode(signature)
            })),
        ),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"assertion_signing_unavailable"})),
        ),
    }
}

async fn liveness() -> StatusCode {
    StatusCode::NO_CONTENT
}

pub async fn serve(config: BrokerConfig) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let http = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(10))
        .build()?;
    let state = BrokerState {
        config: config.clone(),
        http,
    };
    let app = Router::new()
        .route("/health/live", get(liveness))
        .route("/v1/sign-tenant-assertion", post(sign_tenant_assertion))
        .layer(DefaultBodyLimit::max(32 * 1024))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    tracing::info!(address = %config.bind_addr, "SNARG-PQ assertion broker started");
    axum::serve(listener, app).await?;
    Ok(())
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
    fn accepts_all_supported_actor_types() {
        for actor in ["human", "service", "worker"] {
            let mut value = claims();
            value.actor_type = actor.into();
            assert!(validate_identity_claims(value, "https://identity.example").is_ok());
        }
    }

    #[test]
    fn rejects_invalid_identity_and_membership_claims() {
        let mut value = claims();
        value.iss = "https://other.example".into();
        assert!(validate_identity_claims(value, "https://identity.example").is_err());

        let mut value = claims();
        value.sub.clear();
        assert!(validate_identity_claims(value, "https://identity.example").is_err());

        let mut value = claims();
        value.tenant_id = "tenant/a".into();
        assert!(validate_identity_claims(value, "https://identity.example").is_err());

        for version in ["", "0", "00", "07", "+7", "18446744073709551616"] {
            let mut value = claims();
            value.membership_version = version.into();
            assert!(validate_identity_claims(value, "https://identity.example").is_err());
        }
    }
}
