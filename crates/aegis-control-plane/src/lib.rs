//! Initial control-plane service boundary. No HTTP server, database connection,
//! OIDC verification, or tenant authorization is implemented in this crate.

use std::{fmt, net::SocketAddr};

#[derive(Clone)]
pub struct ControlPlaneConfig {
    database_url: String,
    bind_addr: SocketAddr,
    service_name: String,
}

impl fmt::Debug for ControlPlaneConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneConfig")
            .field("database_url", &"[REDACTED]")
            .field("bind_addr", &self.bind_addr)
            .field("service_name", &self.service_name)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    MissingDatabaseUrl,
    InvalidDatabaseUrl,
    InvalidBindAddress,
    InvalidServiceName,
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
        for (key, value) in pairs {
            match key.as_ref() {
                "DATABASE_URL" => database_url = Some(value.as_ref().to_owned()),
                "AEGIS_BIND_ADDR" => bind_addr = Some(value.as_ref().to_owned()),
                "AEGIS_SERVICE_NAME" => service_name = Some(value.as_ref().to_owned()),
                _ => {}
            }
        }
        let database_url = database_url
            .filter(|v| !v.trim().is_empty())
            .ok_or(ConfigError::MissingDatabaseUrl)?;
        if !(database_url.starts_with("postgres://")
            || database_url.starts_with("postgresql://"))
        {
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
        Ok(Self {
            database_url,
            bind_addr,
            service_name,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Readiness {
    pub configuration_valid: bool,
    pub database_available: bool,
    pub migrations_current: bool,
}

impl Readiness {
    pub fn is_ready(self) -> bool {
        self.configuration_valid && self.database_available && self.migrations_current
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
    }

    #[test]
    fn rejects_missing_or_non_postgres_database_url() {
        assert_eq!(
            ControlPlaneConfig::from_pairs(Vec::<(&str, &str)>::new()).unwrap_err(),
            ConfigError::MissingDatabaseUrl
        );
        assert_eq!(
            ControlPlaneConfig::from_pairs([("DATABASE_URL", "mysql://localhost/db")])
                .unwrap_err(),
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
            migrations_current: true,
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
                migrations_current: false,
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
