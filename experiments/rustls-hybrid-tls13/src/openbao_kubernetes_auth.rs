//! OpenBao Kubernetes auth using a host-supplied projected ServiceAccount JWT.
//!
//! The host is responsible for obtaining and refreshing the projected JWT.
//! This module never reads token files, environment variables, or Kubernetes
//! APIs. It exchanges the short-lived JWT for an OpenBao token and exposes
//! explicit renewal and revocation; no background scheduler is hidden here.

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

/// Short-lived OpenBao token returned by Kubernetes auth.
pub struct OpenBaoKubernetesTokenLease {
    token: Zeroizing<String>,
    expires_at: Instant,
    renewable: bool,
}

impl OpenBaoKubernetesTokenLease {
    pub fn token(&self) -> &str { self.token.as_str() }
    pub fn renewable(&self) -> bool { self.renewable }
    pub fn renewal_due(&self, safety_window: Duration) -> bool {
        self.renewable && Instant::now() + safety_window >= self.expires_at
    }
    pub fn remaining(&self) -> Duration {
        self.expires_at.saturating_duration_since(Instant::now())
    }
}

/// Kubernetes auth client. Role and projected JWT are supplied by the host.
pub struct OpenBaoKubernetesAuth {
    client: Client,
    base_url: Url,
    role: String,
    jwt: Zeroizing<String>,
}

impl OpenBaoKubernetesAuth {
    pub fn new(base_url: &str, role: String, jwt: String, timeout: Duration) -> Result<Self, String> {
        if role.trim().is_empty() || role.as_bytes().iter().any(|b| *b == b'\r' || *b == b'\n')
            || jwt.trim().is_empty()
            || jwt.as_bytes().iter().any(|b| *b == b'\r' || *b == b'\n') {
            return Err("OpenBao Kubernetes role or projected JWT is empty or malformed".into());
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
            .build().map_err(|_| "could not initialize OpenBao Kubernetes auth client")?;
        Ok(Self { client, base_url: url, role, jwt: Zeroizing::new(jwt) })
    }

    /// Exchange a projected ServiceAccount JWT for a short-lived OpenBao token.
    pub fn login(&self) -> Result<OpenBaoKubernetesTokenLease, String> {
        let body = serde_json::json!({ "role": self.role, "jwt": self.jwt.as_str() });
        let response = self.post("/v1/auth/kubernetes/login", body, None)?;
        let envelope = response.json::<AuthEnvelope>()
            .map_err(|_| "OpenBao Kubernetes authentication response was invalid")?;
        lease_from_auth(envelope)
    }

    pub fn renew(&self, lease: &OpenBaoKubernetesTokenLease) -> Result<OpenBaoKubernetesTokenLease, String> {
        if !lease.renewable || lease.remaining().is_zero() {
            return Err("OpenBao token is not renewable or has expired; refresh workload identity and log in again".into());
        }
        let response = self.post("/v1/auth/token/renew-self", serde_json::json!({}), Some(lease.token()))?;
        let envelope = response.json::<AuthEnvelope>()
            .map_err(|_| "OpenBao token renewal response was invalid")?;
        lease_from_auth(envelope)
    }

    pub fn revoke(&self, lease: &OpenBaoKubernetesTokenLease) -> Result<(), String> {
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
        let response = request.send().map_err(|_| "OpenBao Kubernetes auth request failed")?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("OpenBao Kubernetes auth returned HTTP {}", status.as_u16()));
        }
        Ok(response)
    }
}

fn lease_from_auth(response: AuthEnvelope) -> Result<OpenBaoKubernetesTokenLease, String> {
    if response.auth.client_token.trim().is_empty() || response.auth.lease_duration == 0
        || response.auth.lease_duration > 31_536_000 {
        return Err("OpenBao returned invalid token lease metadata".into());
    }
    let expires_at = Instant::now().checked_add(Duration::from_secs(response.auth.lease_duration))
        .ok_or("OpenBao token lease duration overflow")?;
    Ok(OpenBaoKubernetesTokenLease {
        token: Zeroizing::new(response.auth.client_token),
        expires_at,
        renewable: response.auth.renewable,
    })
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
        assert!(OpenBaoKubernetesAuth::new("http://bao.internal:8200", "snarg".into(), "jwt".into(), Duration::from_secs(2)).is_err());
        assert!(OpenBaoKubernetesAuth::new("https://user:pass@bao.internal:8200", "snarg".into(), "jwt".into(), Duration::from_secs(2)).is_err());
    }

    #[test]
    fn permits_loopback_http_for_local_development() {
        assert!(OpenBaoKubernetesAuth::new("http://127.0.0.1:8200", "snarg".into(), "jwt".into(), Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn rejects_missing_identity_and_excessive_timeout() {
        assert!(OpenBaoKubernetesAuth::new("https://bao.internal:8200", " ".into(), "jwt".into(), Duration::from_secs(2)).is_err());
        assert!(OpenBaoKubernetesAuth::new("https://bao.internal:8200", "snarg".into(), " ".into(), Duration::from_secs(2)).is_err());
        assert!(OpenBaoKubernetesAuth::new("https://bao.internal:8200", "snarg".into(), "jwt".into(), Duration::from_secs(60)).is_err());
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
