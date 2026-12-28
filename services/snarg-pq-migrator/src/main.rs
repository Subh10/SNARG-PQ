use std::{env, str::FromStr, time::Duration};

use sqlx::{
    Connection,
    postgres::{PgConnectOptions, PgConnection, PgSslMode},
};
use tokio::time::timeout;

mod preflight;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

const DEFAULT_STATEMENT_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_OVERALL_TIMEOUT_SECS: u64 = 900;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if MIGRATOR.migrations.is_empty() {
        return Err("no approved production migrations are embedded; refusing to run".into());
    }

    let database_url = env::var("SNARG_PQ_MIGRATOR_DATABASE_URL")
        .map_err(|_| "SNARG_PQ_MIGRATOR_DATABASE_URL must be configured")?;
    if database_url.trim().is_empty() {
        return Err("SNARG_PQ_MIGRATOR_DATABASE_URL must not be empty".into());
    }

    let statement_timeout_ms = parse_positive_env(
        "SNARG_PQ_MIGRATOR_STATEMENT_TIMEOUT_MS",
        DEFAULT_STATEMENT_TIMEOUT_MS,
    )?;
    let overall_timeout_secs = parse_positive_env(
        "SNARG_PQ_MIGRATOR_OVERALL_TIMEOUT_SECS",
        DEFAULT_OVERALL_TIMEOUT_SECS,
    )?;

    let mut options = PgConnectOptions::from_str(&database_url)?;
    options = options.ssl_mode(PgSslMode::VerifyFull);

    // One dedicated connection is retained for SQLx's session-scoped advisory lock.
    let mut connection = PgConnection::connect_with(&options).await?;
    preflight::verify_bootstrap_roles(&mut connection).await?;
    sqlx::query("SELECT set_config('statement_timeout', $1, false)")
        .bind(format!("{statement_timeout_ms}ms"))
        .execute(&mut connection)
        .await?;

    timeout(
        Duration::from_secs(overall_timeout_secs),
        MIGRATOR.run(&mut connection),
    )
    .await
    .map_err(|_| "migration deadline exceeded; connection dropped to release session lock")??;

    connection.close().await?;
    println!("SNARG-PQ production migrations completed successfully");
    Ok(())
}

fn parse_positive_env(name: &str, default: u64) -> Result<u64, Box<dyn std::error::Error>> {
    match env::var(name) {
        Ok(value) => {
            let parsed = value.parse::<u64>()?;
            if parsed == 0 {
                return Err(format!("{name} must be greater than zero").into());
            }
            Ok(parsed)
        }
        Err(env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(format!("{name} must be valid UTF-8: {error}").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::MIGRATOR;

    #[test]
    fn production_migrator_embeds_the_reviewed_identity_and_authority_schema_migrations() {
        assert_eq!(MIGRATOR.migrations.len(), 9);
        assert_eq!(
            MIGRATOR.migrations[0].description,
            "production identity trust anchor registry"
        );
        assert_eq!(
            MIGRATOR.migrations[1].description,
            "production transaction scoped tenant assertion challenges"
        );
        assert_eq!(
            MIGRATOR.migrations[2].description,
            "production tenant assertion verifier"
        );
        assert_eq!(
            MIGRATOR.migrations[3].description,
            "transaction bound verified identity binding"
        );
        assert_eq!(
            MIGRATOR.migrations[4].description,
            "production tenant authority schema"
        );
        assert_eq!(
            MIGRATOR.migrations[5].description,
            "transaction bound tenant authorization api"
        );
        assert_eq!(
            MIGRATOR.migrations[6].description,
            "transaction bound membership provisioning api"
        );
        assert_eq!(
            MIGRATOR.migrations[7].description,
            "transaction bound membership role administration api"
        );
        assert_eq!(
            MIGRATOR.migrations[8].description,
            "audit outbox exporter claim ack api"
        );
        assert_eq!(
            MIGRATOR.migrations[8].description,
            "audit outbox exporter claim ack api"
        );
    }
}
