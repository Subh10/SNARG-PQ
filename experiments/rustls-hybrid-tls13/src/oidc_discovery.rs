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

    if metadata.token_endpoint().is_none() {
        return Err(OidcDiscoveryError::MissingTokenEndpoint);
    }

    let endpoints = [
        metadata.authorization_endpoint().as_str(),
        metadata.token_endpoint().expect("checked above").as_str(),
        metadata.jwks_uri().as_str(),
    ];
    for endpoint in endpoints {
        let parsed = Url::parse(endpoint)
            .map_err(|_| OidcDiscoveryError::InsecureOrInvalidMetadataEndpoint)?;
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(OidcDiscoveryError::InsecureOrInvalidMetadataEndpoint);
        }
    }

    Ok(metadata)
}
