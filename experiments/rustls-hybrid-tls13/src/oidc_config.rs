//! Fail-closed configuration boundary for the human OIDC broker.
//!
//! This module validates deployment configuration only. It does not perform
//! discovery, OAuth authorization, JWT verification, session management, or
//! tenant authorization. Those responsibilities must use a reviewed OIDC
//! implementation and the authoritative PostgreSQL tenant service.

use std::{collections::BTreeSet, path::PathBuf};
use url::Url;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcBrokerConfig {
    pub issuer_url: Url,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    pub redirect_uri: Url,
    pub public_base_url: Url,
    pub allowed_id_token_algorithms: BTreeSet<String>,
    pub clock_skew_seconds: u64,
    pub session_ttl_seconds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OidcConfigError {
    Missing(&'static str),
    InvalidUrl(&'static str),
    InsecureUrl(&'static str),
    UrlCredentialsForbidden(&'static str),
    UrlQueryOrFragmentForbidden(&'static str),
    NonCanonicalUrl(&'static str),
    InvalidClientId,
    InvalidSecretFilePath,
    InvalidAlgorithm,
    EmptyAlgorithmAllowlist,
    ClockSkewOutOfRange,
    SessionTtlOutOfRange,
    RedirectOriginMismatch,
}

impl OidcBrokerConfig {
    /// Construct configuration from explicit deployment values. Secrets are
    /// represented only by a mounted file path and are never read or logged.
    pub fn validate(
        issuer_url: &str,
        client_id: &str,
        client_secret_file: PathBuf,
        redirect_uri: &str,
        public_base_url: &str,
        allowed_id_token_algorithms: impl IntoIterator<Item = String>,
        clock_skew_seconds: u64,
        session_ttl_seconds: u64,
    ) -> Result<Self, OidcConfigError> {
        let issuer_url = parse_https_url(issuer_url, "SNARG_OIDC_ISSUER_URL")?;
        let redirect_uri = parse_https_url(redirect_uri, "SNARG_OIDC_REDIRECT_URI")?;
        let public_base_url = parse_https_url(public_base_url, "SNARG_PUBLIC_BASE_URL")?;

        if client_id.trim().is_empty() || client_id.len() > 256 {
            return Err(OidcConfigError::InvalidClientId);
        }
        if !client_id.is_ascii() || client_id.chars().any(char::is_control) {
            return Err(OidcConfigError::InvalidClientId);
        }
        if client_secret_file.as_os_str().is_empty() {
            return Err(OidcConfigError::InvalidSecretFilePath);
        }

        let algorithms: BTreeSet<String> = allowed_id_token_algorithms.into_iter().collect();
        if algorithms.is_empty() {
            return Err(OidcConfigError::EmptyAlgorithmAllowlist);
        }
        // Explicit asymmetric algorithms only. The eventual OIDC/JWT library
        // must independently enforce key type, signature and algorithm binding.
        if algorithms.iter().any(|algorithm| {
            !matches!(
                algorithm.as_str(),
                "RS256" | "RS384" | "RS512" |
                "PS256" | "PS384" | "PS512" |
                "ES256" | "ES384" | "EdDSA"
            )
        }) {
            return Err(OidcConfigError::InvalidAlgorithm);
        }
        if clock_skew_seconds > 120 {
            return Err(OidcConfigError::ClockSkewOutOfRange);
        }
        if !(60..=86_400).contains(&session_ttl_seconds) {
            return Err(OidcConfigError::SessionTtlOutOfRange);
        }
        if redirect_uri.origin() != public_base_url.origin() {
            return Err(OidcConfigError::RedirectOriginMismatch);
        }

        Ok(Self {
            issuer_url,
            client_id: client_id.to_owned(),
            client_secret_file,
            redirect_uri,
            public_base_url,
            allowed_id_token_algorithms: algorithms,
            clock_skew_seconds,
            session_ttl_seconds,
        })
    }
}

fn parse_https_url(value: &str, field: &'static str) -> Result<Url, OidcConfigError> {
    let parsed = Url::parse(value).map_err(|_| OidcConfigError::InvalidUrl(field))?;
    if parsed.scheme() != "https" {
        return Err(OidcConfigError::InsecureUrl(field));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OidcConfigError::UrlCredentialsForbidden(field));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(OidcConfigError::UrlQueryOrFragmentForbidden(field));
    }
    if parsed.as_str() != value {
        return Err(OidcConfigError::NonCanonicalUrl(field));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> Result<OidcBrokerConfig, OidcConfigError> {
        OidcBrokerConfig::validate(
            "https://id.example.test/realms/snarg",
            "snarg-web",
            PathBuf::from("/run/secrets/oidc-client-secret"),
            "https://snarg.example.test/auth/oidc/callback",
            "https://snarg.example.test",
            ["RS256".to_owned(), "PS256".to_owned()],
            30,
            3_600,
        )
    }

    #[test]
    fn accepts_explicit_secure_configuration() {
        let config = valid().expect("valid OIDC config");
        assert_eq!(config.client_id, "snarg-web");
        assert!(config.allowed_id_token_algorithms.contains("RS256"));
        assert_eq!(config.session_ttl_seconds, 3_600);
    }

    #[test]
    fn rejects_http_issuer_and_redirect() {
        let result = OidcBrokerConfig::validate(
            "http://id.example.test/realms/snarg",
            "snarg-web",
            PathBuf::from("/run/secrets/oidc"),
            "https://snarg.example.test/auth/oidc/callback",
            "https://snarg.example.test",
            ["RS256".to_owned()],
            30,
            3_600,
        );
        assert_eq!(result, Err(OidcConfigError::InsecureUrl("SNARG_OIDC_ISSUER_URL")));
    }

    #[test]
    fn rejects_credentials_query_and_fragment_in_urls() {
        assert_eq!(
            parse_https_url("https://user:pass@id.example.test/realm", "issuer"),
            Err(OidcConfigError::UrlCredentialsForbidden("issuer"))
        );
        assert_eq!(
            parse_https_url("https://id.example.test/realm?next=x", "issuer"),
            Err(OidcConfigError::UrlQueryOrFragmentForbidden("issuer"))
        );
        assert_eq!(
            parse_https_url("https://id.example.test/realm#fragment", "issuer"),
            Err(OidcConfigError::UrlQueryOrFragmentForbidden("issuer"))
        );
    }

    #[test]
    fn rejects_symmetric_none_and_unknown_algorithms() {
        for algorithm in ["none", "HS256", "UNKNOWN"] {
            let result = OidcBrokerConfig::validate(
                "https://id.example.test/realms/snarg",
                "snarg-web",
                PathBuf::from("/run/secrets/oidc"),
                "https://snarg.example.test/auth/oidc/callback",
                "https://snarg.example.test",
                [algorithm.to_owned()],
                30,
                3_600,
            );
            assert_eq!(result, Err(OidcConfigError::InvalidAlgorithm));
        }
    }

    #[test]
    fn rejects_empty_algorithms_and_unbounded_skew_or_session() {
        assert_eq!(
            OidcBrokerConfig::validate(
                "https://id.example.test/realms/snarg", "snarg-web",
                PathBuf::from("/run/secrets/oidc"),
                "https://snarg.example.test/auth/oidc/callback",
                "https://snarg.example.test", [], 30, 3_600,
            ),
            Err(OidcConfigError::EmptyAlgorithmAllowlist)
        );
        assert_eq!(
            OidcBrokerConfig::validate(
                "https://id.example.test/realms/snarg", "snarg-web",
                PathBuf::from("/run/secrets/oidc"),
                "https://snarg.example.test/auth/oidc/callback",
                "https://snarg.example.test", ["RS256".to_owned()], 121, 3_600,
            ),
            Err(OidcConfigError::ClockSkewOutOfRange)
        );
        assert_eq!(
            OidcBrokerConfig::validate(
                "https://id.example.test/realms/snarg", "snarg-web",
                PathBuf::from("/run/secrets/oidc"),
                "https://snarg.example.test/auth/oidc/callback",
                "https://snarg.example.test", ["RS256".to_owned()], 30, 30,
            ),
            Err(OidcConfigError::SessionTtlOutOfRange)
        );
    }

    #[test]
    fn rejects_redirect_origin_mismatch() {
        let result = OidcBrokerConfig::validate(
            "https://id.example.test/realms/snarg",
            "snarg-web",
            PathBuf::from("/run/secrets/oidc"),
            "https://attacker.example.test/auth/oidc/callback",
            "https://snarg.example.test",
            ["RS256".to_owned()],
            30,
            3_600,
        );
        assert_eq!(result, Err(OidcConfigError::RedirectOriginMismatch));
    }

    #[test]
    fn rejects_missing_secret_file_path_and_blank_client_id() {
        assert_eq!(
            OidcBrokerConfig::validate(
                "https://id.example.test/realms/snarg", " ",
                PathBuf::from("/run/secrets/oidc"),
                "https://snarg.example.test/auth/oidc/callback",
                "https://snarg.example.test", ["RS256".to_owned()], 30, 3_600,
            ),
            Err(OidcConfigError::InvalidClientId)
        );
        assert_eq!(
            OidcBrokerConfig::validate(
                "https://id.example.test/realms/snarg", "snarg-web",
                PathBuf::new(),
                "https://snarg.example.test/auth/oidc/callback",
                "https://snarg.example.test", ["RS256".to_owned()], 30, 3_600,
            ),
            Err(OidcConfigError::InvalidSecretFilePath)
        );
    }
}
