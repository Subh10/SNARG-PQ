use std::{net::SocketAddr, str::FromStr};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use serde_json::json;
use sqlx::PgPool;

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub bind_addr: SocketAddr,
    pub database_url: String,
}

impl RuntimeConfig {
    pub fn from_env() -> Result<Self, String> {
        let bind_addr = match std::env::var("SNARG_PQ_BIND_ADDR") {
            Ok(value) => SocketAddr::from_str(&value)
                .map_err(|_| "SNARG_PQ_BIND_ADDR must be a valid socket address".to_owned())?,
            Err(std::env::VarError::NotPresent) => SocketAddr::from(([127, 0, 0, 1], 8080)),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err("SNARG_PQ_BIND_ADDR must be valid UTF-8".to_owned());
            }
        };

        let database_url = std::env::var("SNARG_PQ_DATABASE_URL")
            .map_err(|_| "SNARG_PQ_DATABASE_URL must be configured".to_owned())?;
        if database_url.trim().is_empty() {
            return Err("SNARG_PQ_DATABASE_URL must not be empty".to_owned());
        }

        Ok(Self {
            bind_addr,
            database_url,
        })
    }
}

#[derive(Clone)]
struct AppState {
    pool: Option<PgPool>,
    identity_verifier: Option<security_assets::IdentityVerifier>,
    security_config: Option<security_assets::SecurityApiConfig>,
}

pub fn app() -> Router {
    app_with_state(None)
}

pub fn app_with_pool(pool: PgPool) -> Router {
    app_with_state(Some(pool))
}

fn app_with_state(pool: Option<PgPool>) -> Router {
    Router::new()
        .route("/health/live", get(liveness))
        .route("/health/ready", get(readiness))
        .with_state(AppState {
            pool,
            identity_verifier: None,
            security_config: None,
        })
}

pub fn app_with_security(
    pool: PgPool,
    config: security_assets::SecurityApiConfig,
) -> Result<Router, String> {
    let verifier = security_assets::verifier(config.clone())
        .map_err(|_| "failed to initialize OIDC/OpenBao HTTPS client".to_owned())?;
    Ok(Router::new()
        .route("/health/live", get(liveness))
        .route("/health/ready", get(readiness))
        .route(
            "/v1/security-assets",
            post(security_assets::create_security_asset),
        )
        .route(
            "/v1/security-assets/{asset_id}",
            get(security_assets::get_security_asset),
        )
        .with_state(AppState {
            pool: Some(pool),
            identity_verifier: Some(verifier),
            security_config: Some(config),
        }))
}

async fn liveness() -> Json<serde_json::Value> {
    Json(json!({ "status": "live", "service": "snarg-pq-runtime" }))
}

async fn readiness(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let ready = match state.pool.as_ref() {
        Some(pool) => crate::postgres::is_ready(pool).await,
        None => false,
    };

    if ready {
        (
            StatusCode::OK,
            Json(json!({ "status": "ready", "service": "snarg-pq-runtime" })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "not_ready",
                "reason": "postgresql_unavailable"
            })),
        )
    }
}

pub mod assertion_broker;
pub mod postgres;
pub mod security_assets;

/// Exact SQLx decoding for DB-issued Tenant Assertion v1 challenge context.
pub mod tenant_assertion;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    #[tokio::test]
    async fn liveness_is_available_without_external_dependencies() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn readiness_fails_closed_without_a_database_pool() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn readiness_fails_closed_when_postgresql_is_unreachable() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://snarg:invalid@127.0.0.1:1/snarg")
            .unwrap();
        let response = app_with_pool(pool)
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn protected_security_asset_endpoint_rejects_missing_bearer_before_database_access() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://snarg:invalid@127.0.0.1:1/snarg")
            .unwrap();
        let config = security_assets::SecurityApiConfig {
            oidc_issuer: "https://issuer.example".into(),
            oidc_audience: "snarg-pq-api".into(),
            oidc_jwks_url: "https://issuer.example/.well-known/jwks.json".into(),
            assertion_audience: "snarg-pq-postgresql".into(),
            assertion_key_id: "snarg-assertion-v1".into(),
            assertion_broker_url: "https://assertion-broker.example".into(),
            assertion_broker_token: "test-only-broker-token".into(),
        };
        let app = app_with_security(pool, config).unwrap();
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/security-assets")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"asset_type":"cloud.account","asset_name":"A","external_identifier":"cloud://a","metadata":{},"correlation_id":"abababab-abab-4bab-8bab-abababababab"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn readiness_succeeds_after_a_live_postgresql_round_trip() {
        let Ok(database_url) = std::env::var("SNARG_PQ_TEST_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .expect("CI PostgreSQL service must accept the runtime test connection");

        let response = app_with_pool(pool)
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }
}
