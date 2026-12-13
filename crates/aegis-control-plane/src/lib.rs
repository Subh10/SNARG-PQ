pub mod tenant_session;

//! Initial control-plane configuration and PostgreSQL runtime boundary.
//!
//! This crate does not implement HTTP routing, authentication, OIDC verification,
//! tenant resolution, or application authorization.

use std::{fmt, net::SocketAddr, time::Duration};

use sqlx::{PgPool, postgres::PgPoolOptions};

#[derive(Clone)]
pub struct ControlPlaneConfig {
    database_url: String,
    bind_addr: SocketAddr,
    service_name: String,
    max_connections: u32,
    acquire_timeout: Duration,
}

impl fmt::Debug for ControlPlaneConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneConfig")
            .field("database_url", &"[REDACTED]")
            .field("bind_addr", &self.bind_addr)
            .field("service_name", &self.service_name)
            .field("max_connections", &self.max_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    MissingDatabaseUrl,
    InvalidDatabaseUrl,
    InvalidBindAddress,
    InvalidServiceName,
    InvalidMaxConnections,
    InvalidAcquireTimeout,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingDatabaseUrl => "DATABASE_URL is required",
            Self::InvalidDatabaseUrl => "DATABASE_URL must use postgres:// or postgresql://",
            Self::InvalidBindAddress => "AEGIS_BIND_ADDR must be a valid socket address",
            Self::InvalidServiceName => {
                "AEGIS_SERVICE_NAME must be non-empty and contain no control characters"
            }
            Self::InvalidMaxConnections => {
                "AEGIS_DB_MAX_CONNECTIONS must be an integer from 1 to 100"
            }
            Self::InvalidAcquireTimeout => {
                "AEGIS_DB_ACQUIRE_TIMEOUT_SECS must be an integer from 1 to 120"
            }
        })
    }
}

impl std::error::Error for ConfigError {}

impl ControlPlaneConfig {
    pub fn from_pairs<I, K, V>(pairs: I) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut database_url = None;
        let mut bind_addr = None;
        let mut service_name = None;
        let mut max_connections = None;
        let mut acquire_timeout = None;
        for (key, value) in pairs {
            match key.as_ref() {
                "DATABASE_URL" => database_url = Some(value.as_ref().to_owned()),
                "AEGIS_BIND_ADDR" => bind_addr = Some(value.as_ref().to_owned()),
                "AEGIS_SERVICE_NAME" => service_name = Some(value.as_ref().to_owned()),
                "AEGIS_DB_MAX_CONNECTIONS" => max_connections = Some(value.as_ref().to_owned()),
                "AEGIS_DB_ACQUIRE_TIMEOUT_SECS" => {
                    acquire_timeout = Some(value.as_ref().to_owned())
                }
                _ => {}
            }
        }
        let database_url = database_url
            .filter(|v| !v.trim().is_empty())
            .ok_or(ConfigError::MissingDatabaseUrl)?;
        if !(database_url.starts_with("postgres://") || database_url.starts_with("postgresql://")) {
            return Err(ConfigError::InvalidDatabaseUrl);
        }
        let bind_addr = match bind_addr {
            Some(value) => value.parse().map_err(|_| ConfigError::InvalidBindAddress)?,
            None => SocketAddr::from(([127, 0, 0, 1], 8080)),
        };
        let service_name = service_name.unwrap_or_else(|| "aegis-control-plane".to_owned());
        if service_name.trim().is_empty() || service_name.chars().any(char::is_control) {
            return Err(ConfigError::InvalidServiceName);
        }
        let max_connections = match max_connections {
            Some(value) => value
                .parse::<u32>()
                .ok()
                .filter(|v| (1..=100).contains(v))
                .ok_or(ConfigError::InvalidMaxConnections)?,
            None => 10,
        };
        let acquire_timeout = match acquire_timeout {
            Some(value) => value
                .parse::<u64>()
                .ok()
                .filter(|v| (1..=120).contains(v))
                .ok_or(ConfigError::InvalidAcquireTimeout)?,
            None => 5,
        };
        Ok(Self {
            database_url,
            bind_addr,
            service_name,
            max_connections,
            acquire_timeout: Duration::from_secs(acquire_timeout),
        })
    }

    pub fn database_url(&self) -> &str {
        &self.database_url
    }
    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }
    pub fn service_name(&self) -> &str {
        &self.service_name
    }
    pub fn max_connections(&self) -> u32 {
        self.max_connections
    }
    pub fn acquire_timeout(&self) -> Duration {
        self.acquire_timeout
    }
}

/// Creates a bounded pool and verifies that PostgreSQL accepts a query.
/// The caller must retain this pool for the service lifetime.
pub async fn connect_database(config: &ControlPlaneConfig) -> Result<PgPool, sqlx::Error> {
    let pool = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(config.acquire_timeout)
        .connect(config.database_url())
        .await?;
    sqlx::query("SELECT 1").execute(&pool).await?;
    Ok(pool)
}

/// Checks the required relations from control-plane migration 0011.
/// This is a schema-presence contract, not a migration-version ledger.
pub async fn verify_control_plane_schema(pool: &PgPool) -> Result<(), SchemaReadinessError> {
    const REQUIRED_RELATIONS: &[&str] = &[
        "aegis_control_plane.tenants",
        "aegis_control_plane.principals",
        "aegis_control_plane.memberships",
        "aegis_control_plane.roles",
        "aegis_control_plane.permissions",
        "aegis_control_plane.role_permissions",
        "aegis_control_plane.membership_roles",
        "aegis_control_plane.audit_events",
    ];

    for relation in REQUIRED_RELATIONS {
        let present: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(relation)
            .fetch_one(pool)
            .await
            .map_err(SchemaReadinessError::Database)?;
        if !present {
            return Err(SchemaReadinessError::MissingRelation(
                (*relation).to_owned(),
            ));
        }
    }
    Ok(())
}

#[derive(Debug)]
pub enum SchemaReadinessError {
    Database(sqlx::Error),
    MissingRelation(String),
}

impl fmt::Display for SchemaReadinessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(f, "schema readiness query failed: {error}"),
            Self::MissingRelation(relation) => {
                write!(f, "required control-plane relation is missing: {relation}")
            }
        }
    }
}

impl std::error::Error for SchemaReadinessError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Readiness {
    pub configuration_valid: bool,
    pub database_available: bool,
    pub schema_present: bool,
}

impl Readiness {
    pub fn is_ready(self) -> bool {
        self.configuration_valid && self.database_available && self.schema_present
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_pairs() -> Vec<(&'static str, &'static str)> {
        vec![("DATABASE_URL", "postgresql://user:secret@localhost/aegis")]
    }

    #[test]
    fn accepts_postgres_configuration_and_defaults_to_loopback() {
        let config = ControlPlaneConfig::from_pairs(valid_pairs()).unwrap();
        assert_eq!(config.bind_addr(), "127.0.0.1:8080".parse().unwrap());
        assert_eq!(config.service_name(), "aegis-control-plane");
        assert_eq!(config.max_connections(), 10);
        assert_eq!(config.acquire_timeout(), Duration::from_secs(5));
    }

    #[test]
    fn rejects_missing_or_non_postgres_database_url() {
        assert_eq!(
            ControlPlaneConfig::from_pairs(Vec::<(&str, &str)>::new()).unwrap_err(),
            ConfigError::MissingDatabaseUrl
        );
        assert_eq!(
            ControlPlaneConfig::from_pairs([("DATABASE_URL", "mysql://localhost/db")]).unwrap_err(),
            ConfigError::InvalidDatabaseUrl
        );
    }

    #[test]
    fn rejects_invalid_bind_address_and_service_name() {
        assert_eq!(
            ControlPlaneConfig::from_pairs([
                ("DATABASE_URL", "postgres://localhost/db"),
                ("AEGIS_BIND_ADDR", "bad")
            ])
            .unwrap_err(),
            ConfigError::InvalidBindAddress
        );
        assert_eq!(
            ControlPlaneConfig::from_pairs([
                ("DATABASE_URL", "postgres://localhost/db"),
                ("AEGIS_SERVICE_NAME", "bad\nname")
            ])
            .unwrap_err(),
            ConfigError::InvalidServiceName
        );
    }

    #[test]
    fn rejects_out_of_range_pool_settings() {
        assert_eq!(
            ControlPlaneConfig::from_pairs([
                ("DATABASE_URL", "postgres://localhost/db"),
                ("AEGIS_DB_MAX_CONNECTIONS", "0")
            ])
            .unwrap_err(),
            ConfigError::InvalidMaxConnections
        );
        assert_eq!(
            ControlPlaneConfig::from_pairs([
                ("DATABASE_URL", "postgres://localhost/db"),
                ("AEGIS_DB_MAX_CONNECTIONS", "101")
            ])
            .unwrap_err(),
            ConfigError::InvalidMaxConnections
        );
        assert_eq!(
            ControlPlaneConfig::from_pairs([
                ("DATABASE_URL", "postgres://localhost/db"),
                ("AEGIS_DB_ACQUIRE_TIMEOUT_SECS", "0")
            ])
            .unwrap_err(),
            ConfigError::InvalidAcquireTimeout
        );
        assert_eq!(
            ControlPlaneConfig::from_pairs([
                ("DATABASE_URL", "postgres://localhost/db"),
                ("AEGIS_DB_ACQUIRE_TIMEOUT_SECS", "121")
            ])
            .unwrap_err(),
            ConfigError::InvalidAcquireTimeout
        );
    }

    #[test]
    fn debug_output_redacts_database_credentials() {
        let config = ControlPlaneConfig::from_pairs(valid_pairs()).unwrap();
        let debug = format!("{config:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("secret"));
    }

    #[test]
    fn readiness_requires_every_dependency() {
        let ready = Readiness {
            configuration_valid: true,
            database_available: true,
            schema_present: true,
        };
        assert!(ready.is_ready());
        assert!(
            !Readiness {
                database_available: false,
                ..ready
            }
            .is_ready()
        );
        assert!(
            !Readiness {
                schema_present: false,
                ..ready
            }
            .is_ready()
        );
        assert!(
            !Readiness {
                configuration_valid: false,
                ..ready
            }
            .is_ready()
        );
    }
}
