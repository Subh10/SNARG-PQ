//! OpenBao Transit adapter for tenant evidence DEK wrapping.
//!
//! The application retains AES-256-GCM payload encryption. OpenBao Transit
//! encrypts only the per-record DEK, with the canonical evidence context passed
//! as authenticated associated data. Raw DEKs and tokens are never persisted.

use crate::evidence_envelope_encryption::{EvidenceAad, EvidenceDekProvider};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use reqwest::{blocking::Client, header::HeaderValue, Url};
use serde::Deserialize;
use std::{net::IpAddr, time::Duration};
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize)]
struct TransitResponse {
    data: TransitData,
}

#[derive(Deserialize)]
struct TransitData {
    ciphertext: Option<String>,
    plaintext: Option<String>,
}

/// Synchronous OpenBao Transit client. Use a narrowly scoped token with only
/// update access to the configured encrypt/decrypt endpoints.
pub struct OpenBaoTransitDekProvider {
    client: Client,
    base_url: Url,
    transit_mount: String,
    key_name: String,
    expected_tenant_id: String,
    token: Zeroizing<String>,
}

impl OpenBaoTransitDekProvider {
    pub fn new(
        base_url: &str,
        transit_mount: &str,
        key_name: &str,
        expected_tenant_id: &str,
        token: String,
        timeout: Duration,
    ) -> Result<Self, String> {
        if token.trim().is_empty() || token.contains(['\\r', '\\n']) {
            return Err("OpenBao token is empty or contains invalid header characters".into());
        }
        if expected_tenant_id.trim().is_empty() { return Err(\"OpenBao provider requires an explicit tenant identity\".into()); }\n        validate_path_segment(transit_mount)?;
        validate_path_segment(key_name)?;
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err("OpenBao request timeout must be between 1ms and 30s".into());
        }
        let mut url = Url::parse(base_url).map_err(|_| "invalid OpenBao base URL")?;
        if !url.username().is_empty() || url.password().is_some()
            || url.query().is_some() || url.fragment().is_some() {
            return Err("OpenBao base URL must not contain credentials, query, or fragment".into());
        }
        let local_http = url.scheme() == "http" && is_loopback(&url);
        if url.scheme() != "https" && !local_http {
            return Err("OpenBao requires HTTPS except for loopback development endpoints".into());
        }
        if url.host_str().is_none() {
            return Err("OpenBao base URL must include a host".into());
        }
        let path = url.path().trim_end_matches('/');
        url.set_path(path);
        let client = Client::builder()
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "could not initialize OpenBao HTTP client")?;
        Ok(Self {
            client,
            base_url: url,
            transit_mount: transit_mount.to_owned(),
            key_name: key_name.to_owned(),
            expected_tenant_id: expected_tenant_id.to_owned(),
            token: Zeroizing::new(token),
        })
    }

    fn endpoint(&self, operation: &str) -> Result<Url, String> {
        let mut url = self.base_url.clone();
        let prefix = url.path().trim_end_matches('/');
        url.set_path(&format!("{prefix}/v1/{}/{}/{}", self.transit_mount, operation, self.key_name));
        Ok(url)
    }

    fn post_transit(&self, operation: &str, body: serde_json::Value) -> Result<TransitResponse, String> {
        let url = self.endpoint(operation)?;
        let token = HeaderValue::from_str(self.token.as_str())
            .map_err(|_| "invalid OpenBao token header")?;
        let response = self.client.post(url)
            .header("X-Vault-Token", token)
            .json(&body)
            .send()
            .map_err(|_| "OpenBao Transit request failed")?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("OpenBao Transit returned HTTP {}", status.as_u16()));
        }
        response.json::<TransitResponse>()
            .map_err(|_| "OpenBao Transit returned an invalid response")
    }
}

impl EvidenceDekProvider for OpenBaoTransitDekProvider {
    fn wrap_dek(&self, aad: &EvidenceAad, plaintext_dek: &[u8; 32]) -> Result<Vec<u8>, String> {
        if aad.tenant_id != self.expected_tenant_id || aad.key_id.is_nil() || aad.key_version == 0 {
            return Err("OpenBao key identity is invalid".into());
        }
        let associated_data = BASE64.encode(aad.encode()?);
        let plaintext = BASE64.encode(plaintext_dek);
        let response = self.post_transit(
            "encrypt",
            serde_json::json!({ "plaintext": plaintext, "associated_data": associated_data }),
        )?;
        let ciphertext = response.data.ciphertext.ok_or("OpenBao encrypt response omitted ciphertext")?;
        if ciphertext.len() > 8192 || !ciphertext.starts_with("vault:v") {
            return Err("OpenBao returned an invalid or oversized Transit ciphertext".into());
        }
        Ok(ciphertext.into_bytes())
    }

    fn unwrap_dek(&self, aad: &EvidenceAad, wrapped_dek: &[u8]) -> Result<[u8; 32], String> {
        if aad.key_id.is_nil() || aad.key_version == 0 {
            return Err("OpenBao key identity is invalid".into());
        }
        let ciphertext = std::str::from_utf8(wrapped_dek)
            .map_err(|_| "OpenBao wrapped DEK is not valid UTF-8")?;
        if ciphertext.len() > 8192 || !ciphertext.starts_with("vault:v") {
            return Err("OpenBao wrapped DEK has an invalid format".into());
        }
        let associated_data = BASE64.encode(aad.encode()?);
        let response = self.post_transit(
            "decrypt",
            serde_json::json!({ "ciphertext": ciphertext, "associated_data": associated_data }),
        )?;
        let plaintext = response.data.plaintext.ok_or("OpenBao decrypt response omitted plaintext")?;
        let mut decoded = Zeroizing::new(BASE64.decode(plaintext)
            .map_err(|_| "OpenBao returned invalid base64 plaintext")?);
        if decoded.len() != 32 {
            decoded.zeroize();
            return Err("OpenBao returned a DEK with an invalid length".into());
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(dek)
    }
}

fn transit_version(ciphertext: &str) -> Option<u32> {\n    let version = ciphertext.strip_prefix(\"vault:v\")?.split_once(':')?.0;\n    version.parse().ok()\n}\n\nfn validate_path_segment(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128
        || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("OpenBao mount and key names must be simple path segments".into());
    }
    Ok(())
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
    fn rejects_non_tls_remote_endpoints_and_url_credentials() {
        assert!(OpenBaoTransitDekProvider::new(
            "http://openbao.internal:8200", "transit", "tenant_a", "token".into(),
            Duration::from_secs(2)
        ).is_err());
        assert!(OpenBaoTransitDekProvider::new(
            "https://user:pass@openbao.internal:8200", "transit", "tenant_a", "token".into(),
            Duration::from_secs(2)
        ).is_err());
    }

    #[test]
    fn accepts_loopback_http_only_for_local_development() {
        assert!(OpenBaoTransitDekProvider::new(
            "http://127.0.0.1:8200", "transit", "tenant_a", "token".into(),
            Duration::from_secs(2)
        ).is_ok());
    }

    #[test]
    fn rejects_path_injection_and_invalid_timeouts() {
        assert!(validate_path_segment("../transit").is_err());
        assert!(validate_path_segment("tenant/a").is_err());
        assert!(OpenBaoTransitDekProvider::new(
            "https://openbao.internal:8200", "transit", "tenant_a", "token".into(),
            Duration::from_secs(60)
        ).is_err());
    }
}
