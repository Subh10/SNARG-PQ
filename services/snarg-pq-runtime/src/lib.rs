use std::{net::SocketAddr, str::FromStr};

use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use serde_json::json;

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub bind_addr: SocketAddr,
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

        Ok(Self { bind_addr })
    }
}

#[derive(Clone, Copy)]
struct Readiness {
    dependencies_initialized: bool,
}

pub fn app() -> Router {
    app_with_readiness(false)
}

fn app_with_readiness(dependencies_initialized: bool) -> Router {
    Router::new()
        .route("/health/live", get(liveness))
        .route("/health/ready", get(readiness))
        .with_state(Readiness {
            dependencies_initialized,
        })
}

async fn liveness() -> Json<serde_json::Value> {
    Json(json!({ "status": "live", "service": "snarg-pq-runtime" }))
}

async fn readiness(State(state): State<Readiness>) -> (StatusCode, Json<serde_json::Value>) {
    if state.dependencies_initialized {
        (
            StatusCode::OK,
            Json(json!({ "status": "ready", "service": "snarg-pq-runtime" })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "not_ready",
                "reason": "runtime_dependencies_not_initialized"
            })),
        )
    }
}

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
    async fn readiness_fails_closed_until_dependencies_are_initialized() {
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
    async fn readiness_reports_ready_only_after_dependency_initialization() {
        let response = app_with_readiness(true)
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
