use std::time::Duration;

use snarg_pq_audit_exporter::{Config, Exporter};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env().map_err(std::io::Error::other)?;
    let exporter = Exporter::new(config).await?;
    tracing::info!("SNARG-PQ independent audit exporter started");

    loop {
        match exporter.export_once().await {
            Ok(0) => tokio::time::sleep(Duration::from_secs(5)).await,
            Ok(count) => tracing::info!(
                events = count,
                "immutable audit batch archived and acknowledged"
            ),
            Err(error) => {
                // Never acknowledge on archive/signature/verification errors.
                tracing::error!(%error, "audit export attempt failed; lease will expire for safe reclaim");
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}
