use std::{path::PathBuf, time::Duration};

use snarg_pq_audit_exporter::{Config, Exporter};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "export".to_owned());
    let config = if command == "export" {
        Config::from_env()
    } else {
        Config::from_archive_env()
    }
    .map_err(std::io::Error::other)?;
    let exporter = Exporter::new(config).await?;

    match command.as_str() {
        "verify" => {
            let stream = args
                .next()
                .ok_or("usage: snarg-pq-audit-exporter verify <stream-id>")?;
            if args.next().is_some() {
                return Err("unexpected verify arguments".into());
            }
            let (report, _) = exporter.verify_archive(&stream).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        "restore" => {
            let stream = args
                .next()
                .ok_or("usage: snarg-pq-audit-exporter restore <stream-id> <output.ndjson>")?;
            let output = PathBuf::from(args.next().ok_or("restore output path is required")?);
            if args.next().is_some() {
                return Err("unexpected restore arguments".into());
            }
            let report = exporter.restore_archive(&stream, &output).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        "export" => {
            if args.next().is_some() {
                return Err("export takes no positional arguments".into());
            }
            tracing::info!("SNARG-PQ independent audit exporter started");
            loop {
                match exporter.export_once().await {
                    Ok(0) => tokio::time::sleep(Duration::from_secs(5)).await,
                    Ok(count) => tracing::info!(
                        events = count,
                        "immutable audit batch archived and acknowledged"
                    ),
                    Err(error) => {
                        tracing::error!(%error, "audit export attempt failed; lease will expire for safe reclaim");
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                }
            }
        }
        _ => Err("command must be export, verify, or restore".into()),
    }
}
