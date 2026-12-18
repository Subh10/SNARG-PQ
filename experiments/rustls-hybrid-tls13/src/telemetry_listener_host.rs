//! Bound telemetry HTTP listener lifecycle.
//!
//! The embedding process explicitly supplies an already-validated listener
//! policy. Private-network TLS must be terminated by a trusted ingress or
//! service mesh; this module does not implement TLS or configure firewalls.

use std::{io, net::SocketAddr};

use axum::Router;
use tokio::{net::TcpListener, sync::watch};

use super::telemetry_listener_policy::TelemetryListenerPolicy;

#[derive(Debug)]
pub enum TelemetryListenerHostError {
    Bind(io::Error),
    Serve(io::Error),
}

impl std::fmt::Display for TelemetryListenerHostError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bind(error) => write!(formatter, "bind telemetry listener: {error}"),
            Self::Serve(error) => write!(formatter, "serve telemetry listener: {error}"),
        }
    }
}

impl std::error::Error for TelemetryListenerHostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind(error) | Self::Serve(error) => Some(error),
        }
    }
}

/// Bind only the address accepted by the explicit exposure policy.
///
/// Keeping this function separate lets an embedding host report the actual
/// bound address before it starts serving. The policy is validation, not a
/// substitute for network firewalling or TLS termination.
pub async fn bind_telemetry_listener(
    policy: &TelemetryListenerPolicy,
) -> Result<TcpListener, TelemetryListenerHostError> {
    TcpListener::bind(policy.bind_address())
        .await
        .map_err(TelemetryListenerHostError::Bind)
}

/// Serve the authenticated telemetry router until shutdown is signalled or
/// the shutdown sender is dropped. Axum stops accepting new requests and
/// gracefully drains in-flight connections according to its server behavior.
pub async fn serve_telemetry_listener(
    listener: TcpListener,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), TelemetryListenerHostError> {
    let serve = axum::serve(listener, router).with_graceful_shutdown(async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            if shutdown.changed().await.is_err() || *shutdown.borrow() {
                break;
            }
        }
    });

    serve.await.map_err(TelemetryListenerHostError::Serve)
}

/// Return the actual local address after binding (useful for port 0 in tests).
pub fn telemetry_listener_local_addr(listener: &TcpListener) -> io::Result<SocketAddr> {
    listener.local_addr()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry_listener_policy::{TelemetryListenerExposure, TelemetryListenerPolicy};

    #[tokio::test]
    async fn binds_only_the_policy_approved_loopback_address() {
        let policy = TelemetryListenerPolicy::new(
            "127.0.0.1:0".parse().unwrap(),
            TelemetryListenerExposure::LoopbackOnly,
            false,
        ).unwrap();
        let listener = bind_telemetry_listener(&policy).await.unwrap();
        let address = telemetry_listener_local_addr(&listener).unwrap();
        assert!(address.ip().is_loopback());
        assert_ne!(address.port(), 0);
    }

    #[tokio::test]
    async fn shutdown_signal_stops_the_listener_task() {
        let policy = TelemetryListenerPolicy::new(
            "127.0.0.1:0".parse().unwrap(),
            TelemetryListenerExposure::LoopbackOnly,
            false,
        ).unwrap();
        let listener = bind_telemetry_listener(&policy).await.unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            serve_telemetry_listener(listener, Router::new(), shutdown_rx).await
        });

        shutdown_tx.send(true).unwrap();
        task.await.unwrap().unwrap();
    }
}
