//! OpenBao AppRole workload authentication and explicit token lifecycle.
//!
//! This module keeps AppRole credentials in process memory only. It deliberately
//! exposes explicit renew/revoke operations; callers must schedule renewal and
//! shutdown handling in their runtime rather than relying on hidden background
//! threads. Prefer Kubernetes/JWT auth when the deployment platform provides it.

use reqwest::{blocking::Client, header::HeaderValue, Url};
use serde::Deserialize;
use std::{net::IpAddr, time::{Duration, Instant}};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct AuthEnvelope { auth: AuthData }

#[derive(Deserialize)]
struct AuthData {
    client_token: String,
    lease_duration: u64,
    renewable: bool,
}

/// A short-lived OpenBao token and its server-reported lease metadata.
pub struct OpenBaoTokenLease {
    token: Zeroizing<String>,
    expires_at: Instant,
    renewable: bool,
}

impl OpenBaoTokenLease {
    pub fn token(&self) -> &str { self.token.as_str() }
    pub fn renewable(&self) -> bool { self.renewable }
    pub fn renewal_due(&self, safety_window: Duration) -> bool {
        self.renewable && Instant::now() + safety_window >= self.expires_at
    }
    pub fn remaining(&self) -> Duration { self.expires_at.saturating_duration_since(Instant::now()) }
}

/// AppRole login client. Role ID and Secret ID are supplied by the host's
/// workload identity/secret-delivery mechanism and are never persisted here.
pub struct OpenBaoAppRoleAuth {
    client: Client,
    base_url: Url,
    role_id: Zeroizing<String>,
    secret_id: Zeroizing<String>,
}

impl OpenBaoAppRoleAuth {
    pub fn new(base_url: &str, role_id: String, secret_id: String, timeout: Duration) -> Result<Self, String> {
        if role_id.trim().is_empty() || secret_id.trim().is_empty()
            || [role_id.as_bytes(), secret_id.as_bytes()].iter().any(|v| v.iter().any(|b| *b == b'\r' || *b == b'\n')) {
            return Err("OpenBao AppRole credentials are empty or malformed".into());
        }
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err("OpenBao auth timeout must be between 1ms and 30s".into());
        }
        let mut url = Url::parse(base_url).map_err(|_| "invalid OpenBao base URL")?;
        if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
            return Err("OpenBao URL must not contain credentials, query, or fragment".into());
        }
        let local_http = url.scheme() == "http" && is_loopback(&url);
        if url.scheme() != "https" && !local_http {
            return Err("OpenBao requires HTTPS except for loopback development endpoints".into());
        }
        if url.host_str().is_none() { return Err("OpenBao URL must include a host".into()); }
        let path = url.path().trim_end_matches('/').to_owned();
        url.set_path(&path);
        let client = Client::builder()
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build().map_err(|_| "could not initialize OpenBao auth client")?;
        Ok(Self { client, base_url: url, role_id: Zeroizing::new(role_id), secret_id: Zeroizing::new(secret_id) })
    }

    /// Exchange the delivered AppRole credentials for a short-lived token.
    pub fn login(&self) -> Result<OpenBaoTokenLease, String> {
        let body = serde_json::json!({ "role_id": self.role_id.as_str(), "secret_id": self.secret_id.as_str() });
        let response = self.post("/v1/auth/approle/login", body, None)?;
        let envelope = response.json::<AuthEnvelope>()
            .map_err(|_| "OpenBao authentication response was invalid")?;
        lease_from_auth(envelope)
    }

    /// Renew the current token. A non-renewable or expired token must be
    /// replaced by a fresh login; callers must fail closed if renewal fails.
    pub fn renew(&self, lease: &OpenBaoTokenLease) -> Result<OpenBaoTokenLease, String> {
        if !lease.renewable || lease.remaining().is_zero() {
            return Err("OpenBao token is not renewable or has expired; perform a fresh login".into());
        }
        let response = self.post("/v1/auth/token/renew-self", serde_json::json!({}), Some(lease.token()))?;
        let envelope = response.json::<AuthEnvelope>()
            .map_err(|_| "OpenBao token renewal response was invalid")?;
        lease_from_auth(envelope)
    }

    /// Revoke the current token at shutdown or when the workload is retired.
    pub fn revoke(&self, lease: &OpenBaoTokenLease) -> Result<(), String> {
        self.post("/v1/auth/token/revoke-self", serde_json::json!({}), Some(lease.token()))?;
        Ok(())
    }

    fn post(&self, path: &str, body: serde_json::Value, token: Option<&str>) -> Result<reqwest::blocking::Response, String> {
        let mut url = self.base_url.clone();
        url.set_path(&format!("{}{path}", url.path().trim_end_matches('/')));
        let mut request = self.client.post(url).json(&body);
        if let Some(value) = token {
            let mut header = HeaderValue::from_str(value).map_err(|_| "invalid OpenBao token header")?;
            header.set_sensitive(true);
            request = request.header("X-Vault-Token", header);
        }
        let response = request.send().map_err(|_| "OpenBao authentication request failed")?;
        let status = response.status();
        if !status.is_success() { return Err(format!("OpenBao authentication returned HTTP {}", status.as_u16())); }
        Ok(response)
    }
}

fn lease_from_auth(response: AuthEnvelope) -> Result<OpenBaoTokenLease, String> {
    if response.auth.client_token.trim().is_empty() || response.auth.lease_duration == 0
        || response.auth.lease_duration > 31_536_000 {
        return Err("OpenBao returned invalid token lease metadata".into());
    }
    let expires_at = Instant::now().checked_add(Duration::from_secs(response.auth.lease_duration))
        .ok_or("OpenBao token lease duration overflow")?;
    Ok(OpenBaoTokenLease { token: Zeroizing::new(response.auth.client_token), expires_at, renewable: response.auth.renewable })
}

fn is_loopback(url: &Url) -> bool {
    match url.host_str() {
        Some("localhost") => true,
        Some(host) => host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_remote_http_and_embedded_url_credentials() {
        assert!(OpenBaoAppRoleAuth::new("http://bao.internal:8200", "role".into(), "secret".into(), Duration::from_secs(2)).is_err());
        assert!(OpenBaoAppRoleAuth::new("https://user:pass@bao.internal:8200", "role".into(), "secret".into(), Duration::from_secs(2)).is_err());
    }

    #[test]
    fn permits_loopback_http_for_local_development() {
        assert!(OpenBaoAppRoleAuth::new("http://127.0.0.1:8200", "role".into(), "secret".into(), Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn rejects_empty_credentials_and_excessive_timeout() {
        assert!(OpenBaoAppRoleAuth::new("https://bao.internal:8200", " ".into(), "secret".into(), Duration::from_secs(2)).is_err());
        assert!(OpenBaoAppRoleAuth::new("https://bao.internal:8200", "role".into(), "secret".into(), Duration::from_secs(60)).is_err());
    }

    #[test]
    fn validates_server_lease_metadata() {
        let valid = AuthEnvelope { auth: AuthData { client_token: "hvs.test".into(), lease_duration: 60, renewable: true } };
        let lease = lease_from_auth(valid).unwrap();
        assert_eq!(lease.token(), "hvs.test");
        assert!(lease.renewable());
        assert!(!lease.remaining().is_zero());
        let invalid = AuthEnvelope { auth: AuthData { client_token: "".into(), lease_duration: 0, renewable: true } };
        assert!(lease_from_auth(invalid).is_err());
    }
}
