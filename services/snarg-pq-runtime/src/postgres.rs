use std::{str::FromStr, time::Duration};

use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool,
};

/// Establishes a bounded PostgreSQL pool using TLS with certificate and
/// hostname verification. Connection details are never included in errors.
pub async fn connect(database_url: &str) -> Result<PgPool, &'static str> {
    let options = PgConnectOptions::from_str(database_url)
        .map_err(|_| "SNARG_PQ_DATABASE_URL is not a valid PostgreSQL connection URL")?
        .ssl_mode(PgSslMode::VerifyFull);

    PgPoolOptions::new()
        .min_connections(1)
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Duration::from_secs(600))
        .max_lifetime(Duration::from_secs(1800))
        .connect_with(options)
        .await
        .map_err(|_| "PostgreSQL startup connection failed")
}

/// Readiness is based on a live database round trip, not merely pool creation.
pub async fn is_ready(pool: &PgPool) -> bool {
    tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query("SELECT 1").execute(pool),
    )
    .await
    .is_ok_and(|result| result.is_ok())
}
