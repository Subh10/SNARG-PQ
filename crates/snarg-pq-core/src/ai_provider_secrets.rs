//! Opt-in, zeroizing provider credential handling.
//!
//! This module deliberately defines no environment-variable loader, filesystem
//! store, cloud SDK, or default secret backend. Applications implement
//! `ProviderCredentialSource` using their approved secret manager and load a
//! credential only at the point of use. Credentials are never serializable and
//! their Debug representation is always redacted.

use std::fmt;
use zeroize::Zeroize;

/// Maximum credential size accepted by the core boundary (16 KiB).
pub const MAX_PROVIDER_CREDENTIAL_BYTES: usize = 16 * 1024;

/// An opaque provider credential that is zeroized when dropped.
///
/// The value cannot be cloned or serialized. Use `with_secret` to borrow its
/// bytes for a narrowly scoped adapter operation. Callers must still avoid
/// logging, retaining, or copying the borrowed bytes.
pub struct ProviderCredential {
    secret: Vec<u8>,
}

impl ProviderCredential {
    /// Construct a credential from secret-manager bytes.
    pub fn new(secret: Vec<u8>) -> Result<Self, CredentialError> {
        if secret.is_empty() {
            return Err(CredentialError {
                field: "empty_provider_credential",
            });
        }
        if secret.len() > MAX_PROVIDER_CREDENTIAL_BYTES {
            return Err(CredentialError {
                field: "provider_credential_too_large",
            });
        }
        Ok(Self { secret })
    }

    /// Borrow the secret for one operation without exposing it through Debug.
    pub fn with_secret<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        operation(&self.secret)
    }
}

impl Drop for ProviderCredential {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for ProviderCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProviderCredential([REDACTED])")
    }
}

/// Application-owned secret-manager integration point.
///
/// Implementations should fetch credentials from a managed secret store,
/// enforce least-privilege access, avoid caching unless explicitly required,
/// and never log secret values. The core crate provides no default backend.
pub trait ProviderCredentialSource {
    /// Resolve a credential for an explicitly configured provider identifier.
    fn load(
        &self,
        provider_id: &str,
    ) -> Result<ProviderCredential, CredentialError>;
}

/// Opaque, field-only credential errors suitable for safe diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialError {
    pub field: &'static str,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "provider credential rejected: {}", self.field)
    }
}

impl std::error::Error for CredentialError {}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSecretSource;

    impl ProviderCredentialSource for TestSecretSource {
        fn load(
            &self,
            provider_id: &str,
        ) -> Result<ProviderCredential, CredentialError> {
            if provider_id != "test-provider" {
                return Err(CredentialError {
                    field: "provider_not_configured",
                });
            }
            ProviderCredential::new(b"test-secret-value".to_vec())
        }
    }

    #[test]
    fn credential_is_borrowed_without_becoming_debug_output() {
        let credential = ProviderCredential::new(b"top-secret".to_vec()).unwrap();
        assert_eq!(
            credential.with_secret(|secret| secret == b"top-secret"),
            true
        );
        assert_eq!(
            format!("{credential:?}"),
            "ProviderCredential([REDACTED])"
        );
        assert!(!format!("{credential:?}").contains("top-secret"));
    }

    #[test]
    fn empty_and_oversized_credentials_are_rejected() {
        assert_eq!(
            ProviderCredential::new(Vec::new()).unwrap_err().field,
            "empty_provider_credential"
        );
        assert_eq!(
            ProviderCredential::new(vec![b'x'; MAX_PROVIDER_CREDENTIAL_BYTES + 1])
                .unwrap_err()
                .field,
            "provider_credential_too_large"
        );
    }

    #[test]
    fn secret_source_is_application_owned_and_provider_scoped() {
        let source = TestSecretSource;
        let credential = source.load("test-provider").unwrap();
        assert_eq!(
            credential.with_secret(|secret| secret == b"test-secret-value"),
            true
        );
        assert_eq!(
            source.load("unconfigured").unwrap_err().field,
            "provider_not_configured"
        );
    }
}
