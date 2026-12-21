//! Pinned-library discovery boundary for the human OIDC broker.
//!
//! This module performs provider discovery only. It does not create browser
//! redirects, exchange authorization codes, verify ID tokens, create sessions,
//! or authorize tenant operations.

use std::time::Duration;

use openidconnect::{IssuerUrl, core::CoreProviderMetadata};
use url::Url;

use crate::oidc_config::OidcBrokerConfig;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OidcDiscoveryError {
    InvalidConfiguredIssuer,
    DiscoveryFailed,
    IssuerMismatch,
    MissingTokenEndpoint,
    InsecureOrInvalidMetadataEndpoint,
}

/// Discover Keycloak metadata and its JWKS using the configured issuer only.
///
/// Redirects are disabled to prevent discovery/JWKS requests from being
/// redirected to attacker-controlled destinations. A bounded timeout avoids
/// hanging startup or request tasks. Every returned endpoint used by the
/// authorization-code flow must be HTTPS.
pub async fn discover_provider_metadata(
    config: &OidcBrokerConfig,
) -> Result<CoreProviderMetadata, OidcDiscoveryError> {
    let issuer = IssuerUrl::new(config.issuer_url.as_str().to_owned())
        .map_err(|_| OidcDiscoveryError::InvalidConfiguredIssuer)?;
    let http_client = openidconnect::reqwest::ClientBuilder::new()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| OidcDiscoveryError::DiscoveryFailed)?;

    let metadata = CoreProviderMetadata::discover_async(issuer, &http_client)
        .await
        .map_err(|_| OidcDiscoveryError::DiscoveryFailed)?;

    let discovered_issuer = Url::parse(metadata.issuer().as_str())
        .map_err(|_| OidcDiscoveryError::IssuerMismatch)?;
    if discovered_issuer != config.issuer_url {
        return Err(OidcDiscoveryError::IssuerMismatch);
    }

    let token_endpoint = metadata
        .token_endpoint()
        .ok_or(OidcDiscoveryError::MissingTokenEndpoint)?;

    validate_metadata_endpoint(metadata.authorization_endpoint().as_str())?;
    validate_metadata_endpoint(token_endpoint.as_str())?;
    validate_metadata_endpoint(metadata.jwks_uri().as_str())?;

    Ok(metadata)
}

fn validate_metadata_endpoint(endpoint: &str) -> Result<(), OidcDiscoveryError> {
    // Url::parse normalizes some malformed slash forms (for example,
    // "https:///host") into a URL with a host. Validate the raw authority
    // first so an empty authority cannot be normalized into an accepted one.
    let authority = endpoint
        .strip_prefix("https://")
        .and_then(|remainder| remainder.split(['/', '?', '#']).next())
        .filter(|authority| !authority.is_empty())
        .ok_or(OidcDiscoveryError::InsecureOrInvalidMetadataEndpoint)?;

    let parsed = Url::parse(endpoint)
        .map_err(|_| OidcDiscoveryError::InsecureOrInvalidMetadataEndpoint)?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || authority.starts_with(':')
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(OidcDiscoveryError::InsecureOrInvalidMetadataEndpoint);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_https_metadata_endpoint() {
        assert_eq!(
            validate_metadata_endpoint("https://id.example.test/realms/snarg/protocol/openid-connect/auth"),
            Ok(())
        );
    }

    #[test]
    fn rejects_insecure_or_malformed_metadata_endpoints() {
        for endpoint in [
            "http://id.example.test/token",
            "javascript:alert(1)",
            "https://user@id.example.test/token",
            "https://user:secret@id.example.test/token",
            "https://id.example.test/token#fragment",
            "https:///missing-host",
            "not a URL",
        ] {
            assert_eq!(
                validate_metadata_endpoint(endpoint),
                Err(OidcDiscoveryError::InsecureOrInvalidMetadataEndpoint),
                "endpoint should be rejected: {endpoint}"
            );
        }
    }
}
