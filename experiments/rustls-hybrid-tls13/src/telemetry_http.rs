//! Authenticated HTTP surface for worker liveness, readiness, and Prometheus metrics.
//!
//! The router does not bind a socket. The embedding service must choose a
//! trusted listener (prefer loopback or a private network) and enforce TLS at
//! the listener/ingress boundary. Every route is bearer-authenticated.

use std::sync::Arc;

use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::telemetry_outbox_worker_metrics::WorkerMetrics;

#[derive(Clone)]
struct TelemetryHttpState {
    metrics: Arc<WorkerMetrics>,
    bearer_token: Arc<Zeroizing<Vec<u8>>>,
}

/// Construct an authenticated telemetry router.
///
/// Tokens shorter than 32 bytes are rejected. The token is held in zeroizing
/// memory and compared in constant time. Do not expose this router on a public
/// interface without TLS and an upstream network policy.
pub fn telemetry_router(
    metrics: Arc<WorkerMetrics>,
    bearer_token: Vec<u8>,
) -> Result<Router, TelemetryHttpConfigError> {
    if bearer_token.len() < 32 {
        return Err(TelemetryHttpConfigError::BearerTokenTooShort);
    }

    let state = TelemetryHttpState {
        metrics,
        bearer_token: Arc::new(Zeroizing::new(bearer_token)),
    };

    Ok(Router::new()
        .route("/healthz", get(liveness))
        .route("/readyz", get(readiness))
        .route("/metrics", get(prometheus_metrics))
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(state, authorize)))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryHttpConfigError {
    BearerTokenTooShort,
}

impl std::fmt::Display for TelemetryHttpConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BearerTokenTooShort => formatter.write_str("telemetry bearer token must contain at least 32 bytes"),
        }
    }
}

impl std::error::Error for TelemetryHttpConfigError {}

async fn authorize(
    State(state): State<TelemetryHttpState>,
    request: axum::http::Request<Body>,
    next: Next,
) -> Response {
    let supplied = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::as_bytes);

    let authorized = supplied
        .map(|candidate| bool::from(candidate.ct_eq(state.bearer_token.as_slice().as_slice())))
        .unwrap_or(false);

    if !authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    next.run(request).await
}

async fn liveness() -> &'static str {
    "ok\n"
}

async fn readiness(State(state): State<TelemetryHttpState>) -> Response {
    if state.metrics.is_ready() {
        (StatusCode::OK, "ready\n").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n").into_response()
    }
}

async fn prometheus_metrics(State(state): State<TelemetryHttpState>) -> Response {
    let body = state.metrics.snapshot().to_prometheus_text();
    let mut response = body.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const TOKEN: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn app(metrics: Arc<WorkerMetrics>) -> Router {
        telemetry_router(metrics, TOKEN.to_vec()).expect("valid test token")
    }

    async fn request(app: Router, path: &str, token: Option<&str>) -> Response {
        let mut builder = Request::builder().uri(path);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        app.oneshot(builder.body(Body::empty()).expect("build request"))
            .await
            .expect("router response")
    }

    #[tokio::test]
    async fn rejects_short_tokens_and_unauthenticated_requests() {
        assert_eq!(
            telemetry_router(Arc::new(WorkerMetrics::default()), b"short".to_vec()).err(),
            Some(TelemetryHttpConfigError::BearerTokenTooShort)
        );
        let response = request(app(Arc::new(WorkerMetrics::default())), "/metrics", None).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn all_routes_require_the_bearer_token() {
        let metrics = Arc::new(WorkerMetrics::default());
        let router = app(metrics);
        for path in ["/healthz", "/readyz", "/metrics"] {
            let response = request(router.clone(), path, Some("wrong-token")).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
    }

    #[tokio::test]
    async fn readiness_tracks_worker_state_and_metrics_are_prometheus_text() {
        let metrics = Arc::new(WorkerMetrics::default());
        let router = app(Arc::clone(&metrics));

        let response = request(router.clone(), "/readyz", Some(std::str::from_utf8(TOKEN).unwrap())).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        metrics.mark_ready();
        let response = request(router.clone(), "/readyz", Some(std::str::from_utf8(TOKEN).unwrap())).await;
        assert_eq!(response.status(), StatusCode::OK);

        let response = request(router, "/metrics", Some(std::str::from_utf8(TOKEN).unwrap())).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains("snarg_telemetry_worker_ready 1"));
        assert!(!text.contains("tenant_id"));
        assert!(!text.contains("event_id"));
    }
}
