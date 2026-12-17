//! AppRole-authenticated OpenBao Transit session for tenant evidence DEKs.
//!
//! The session owns the workload token lease and the Transit provider together.
//! Renewal atomically replaces the provider token only after a successful
//! renew-self response and successful provider reconstruction. Revocation
//! disables further DEK operations in this process.

use crate::{
    evidence_envelope_encryption::{EvidenceAad, EvidenceDekProvider},
    openbao_transit_kms::OpenBaoTransitDekProvider,
    openbao_workload_auth::{OpenBaoAppRoleAuth, OpenBaoTokenLease},
};
use std::time::Duration;

/// Outcome of recovering an OpenBao workload token lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseRecovery {
    Renewed,
    Reauthenticated { previous_token_revoked: bool },
}

/// Couples short-lived AppRole authentication to a tenant-scoped Transit KMS
/// provider. Create one session per workload/tenant/key authorization scope.
pub struct OpenBaoWorkloadTransitSession {
    auth: OpenBaoAppRoleAuth,
    lease: Option<OpenBaoTokenLease>,
    provider: Option<OpenBaoTransitDekProvider>,
    base_url: String,
    transit_mount: String,
    key_name: String,
    tenant_id: String,
    request_timeout: Duration,
}

impl OpenBaoWorkloadTransitSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        base_url: &str,
        role_id: String,
        secret_id: String,
        transit_mount: &str,
        key_name: &str,
        tenant_id: &str,
        request_timeout: Duration,
    ) -> Result<Self, String> {
        if transit_mount.trim().is_empty() || key_name.trim().is_empty() || tenant_id.trim().is_empty() {
            return Err("OpenBao Transit session requires mount, key, and tenant identity".into());
        }
        let auth = OpenBaoAppRoleAuth::new(
            base_url,
            role_id,
            secret_id,
            request_timeout,
        )?;
        Ok(Self {
            auth,
            lease: None,
            provider: None,
            base_url: base_url.to_owned(),
            transit_mount: transit_mount.to_owned(),
            key_name: key_name.to_owned(),
            tenant_id: tenant_id.to_owned(),
            request_timeout,
        })
    }

    /// Authenticate the workload and initialize the scoped Transit provider.
    /// Repeated login is rejected to avoid silently orphaning an existing lease.
    pub fn login(&mut self) -> Result<(), String> {
        if self.lease.is_some() || self.provider.is_some() {
            return Err("OpenBao Transit session is already authenticated".into());
        }
        let lease = self.auth.login()?;
        let provider = self.provider_for(&lease)?;
        self.lease = Some(lease);
        self.provider = Some(provider);
        Ok(())
    }

    /// Renew the token and replace the provider only after both steps succeed.
    /// On failure, callers must fail closed and may explicitly revoke the
    /// currently held lease or discard the session.
    pub fn renew(&mut self) -> Result<(), String> {
        let current = self.lease.as_ref()
            .ok_or("OpenBao Transit session is not authenticated")?;
        let renewed = self.auth.renew(current)?;
        let provider = self.provider_for(&renewed)?;
        self.lease = Some(renewed);
        self.provider = Some(provider);
        Ok(())
    }

    /// Recover from a failed renew-self by authenticating a replacement token.
    /// The active provider is replaced only after fresh login and provider setup succeed.
    pub fn renew_or_reauthenticate(&mut self) -> Result<LeaseRecovery, String> {
        let renewal = {
            let current = self.lease.as_ref()
                .ok_or("OpenBao Transit session is not authenticated")?;
            self.auth.renew(current)
        };
        match renewal {
            Ok(renewed) => {
                let provider = match self.provider_for(&renewed) {
                    Ok(provider) => provider,
                    Err(error) => {
                        let _ = self.auth.revoke(&renewed);
                        return Err(error);
                    }
                };
                self.lease = Some(renewed);
                self.provider = Some(provider);
                Ok(LeaseRecovery::Renewed)
            }
            Err(_) => {
                let replacement = self.auth.login()
                    .map_err(|_| "OpenBao renewal failed and fresh authentication also failed".to_owned())?;
                let provider = match self.provider_for(&replacement) {
                    Ok(provider) => provider,
                    Err(error) => {
                        let _ = self.auth.revoke(&replacement);
                        return Err(error);
                    }
                };
                let previous = self.lease.replace(replacement);
                self.provider = Some(provider);
                let previous_token_revoked = previous
                    .as_ref()
                    .is_some_and(|lease| self.auth.revoke(lease).is_ok());
                Ok(LeaseRecovery::Reauthenticated { previous_token_revoked })
            }
        }
    }

    /// Rotate delivered AppRole credentials without interrupting the active session.
    /// New credentials are tested and a replacement Transit provider is initialized
    /// before promotion. Returns false if the old token could not be revoked after
    /// the new session became active; operators should record and investigate that event.
    pub fn rotate_credentials(
        &mut self,
        role_id: String,
        secret_id: String,
    ) -> Result<bool, String> {
        if self.lease.is_none() || self.provider.is_none() {
            return Err("OpenBao Transit session must be authenticated before credential rotation".into());
        }
        let replacement_auth = OpenBaoAppRoleAuth::new(
            &self.base_url,
            role_id,
            secret_id,
            self.request_timeout,
        )?;
        let replacement_lease = replacement_auth.login()?;
        let replacement_provider = match self.provider_for(&replacement_lease) {
            Ok(provider) => provider,
            Err(error) => {
                let _ = replacement_auth.revoke(&replacement_lease);
                return Err(error);
            }
        };

        let old_auth = std::mem::replace(&mut self.auth, replacement_auth);
        let old_lease = self.lease.replace(replacement_lease);
        self.provider = Some(replacement_provider);
        Ok(old_lease.as_ref().is_some_and(|lease| old_auth.revoke(lease).is_ok()))
    }

    /// Revoke the active workload token and disable further Transit operations.
    pub fn revoke(&mut self) -> Result<(), String> {
        let lease = self.lease.as_ref()
            .ok_or("OpenBao Transit session is not authenticated")?;
        self.auth.revoke(lease)?;
        self.provider = None;
        self.lease = None;
        Ok(())
    }

    pub fn renewal_due(&self, safety_window: Duration) -> bool {
        self.lease.as_ref().is_some_and(|lease| lease.renewal_due(safety_window))
    }

    pub fn remaining_lease(&self) -> Option<Duration> {
        self.lease.as_ref().map(OpenBaoTokenLease::remaining)
    }

    fn provider_for(&self, lease: &OpenBaoTokenLease) -> Result<OpenBaoTransitDekProvider, String> {
        OpenBaoTransitDekProvider::new(
            &self.base_url,
            &self.transit_mount,
            &self.key_name,
            &self.tenant_id,
            lease.token().to_owned(),
            self.request_timeout,
        )
    }

    fn active_provider(&self) -> Result<&OpenBaoTransitDekProvider, String> {
        self.provider.as_ref()
            .ok_or("OpenBao Transit session is not authenticated or has been revoked".into())
    }
}

impl EvidenceDekProvider for OpenBaoWorkloadTransitSession {
    fn wrap_dek(&self, aad: &EvidenceAad, plaintext_dek: &[u8; 32]) -> Result<Vec<u8>, String> {
        self.active_provider()?.wrap_dek(aad, plaintext_dek)
    }

    fn unwrap_dek(&self, aad: &EvidenceAad, wrapped_dek: &[u8]) -> Result<[u8; 32], String> {
        self.active_provider()?.unwrap_dek(aad, wrapped_dek)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_scope_and_invalid_auth_configuration() {
        assert!(OpenBaoWorkloadTransitSession::new(
            "https://openbao.example", "role".into(), "secret".into(),
            "transit", "key", "", Duration::from_secs(2),
        ).is_err());
        assert!(OpenBaoWorkloadTransitSession::new(
            "http://openbao.example", "role".into(), "secret".into(),
            "transit", "key", "tenant-a", Duration::from_secs(2),
        ).is_err());
    }

    #[test]
    fn operations_fail_closed_before_login() {
        let session = OpenBaoWorkloadTransitSession::new(
            "http://127.0.0.1:8200", "role".into(), "secret".into(),
            "transit", "tenant-a", "tenant-a", Duration::from_secs(2),
        ).unwrap();
        assert!(session.remaining_lease().is_none());
        assert!(!session.renewal_due(Duration::from_secs(5)));
        assert!(session.active_provider().is_err());
    }
}
