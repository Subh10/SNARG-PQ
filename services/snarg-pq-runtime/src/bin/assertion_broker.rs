use snarg_pq_runtime::assertion_broker::{BrokerConfig, serve};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let config = BrokerConfig::from_env().map_err(std::io::Error::other)?;
    serve(config).await
}
