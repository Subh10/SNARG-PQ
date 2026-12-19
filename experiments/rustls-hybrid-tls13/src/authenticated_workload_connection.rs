//! Experimental server-owned TLS verifier-profile binding.
//!
//! The acceptor constructs the ServerConfig and the opaque connection wrapper
//! together. Callers cannot attach or substitute profile metadata after the
//! handshake. This is a harness boundary, not production PKI or middleware.

use std::sync::Arc;

use rustls::{
    NamedGroup, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
};
use sha2::{Digest, Sha256};
use x509_parser::prelude::FromDer;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierProfile {
    id: String,
    version: u64,
    tenant_id: String,
    environment: String,
    trust_anchor_sha256: [u8; 32],
}

impl VerifierProfile {
    pub fn id(&self) -> &str { &self.id }
    pub fn version(&self) -> u64 { self.version }
    pub fn tenant_id(&self) -> &str { &self.tenant_id }
    pub fn environment(&self) -> &str { &self.environment }
    pub fn trust_anchor_sha256(&self) -> &[u8; 32] { &self.trust_anchor_sha256 }
}

#[derive(Debug)]
pub enum AcceptorError {
    InvalidProfile,
    InvalidTrustAnchor,
    UnsupportedKeyExchange,
    InvalidServerConfig(rustls::Error),
    InvalidConnection(rustls::Error),
}

/// Owns the exact single-root verifier configuration associated with a profile.
pub struct WorkloadTlsAcceptor {
    config: Arc<ServerConfig>,
    profile: VerifierProfile,
}

impl WorkloadTlsAcceptor {
    pub(crate) fn new(
        profile_id: String,
        profile_version: u64,
        tenant_id: String,
        environment: String,
        trust_anchor: CertificateDer<'static>,
        server_chain: Vec<CertificateDer<'static>>,
        server_key: PrivateKeyDer<'static>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, AcceptorError> {
        if profile_id.trim().is_empty()
            || profile_version == 0
            || tenant_id.trim().is_empty()
            || environment.trim().is_empty()
            || server_chain.is_empty()
        {
            return Err(AcceptorError::InvalidProfile);
        }

        // Do not merely reject classical negotiation at dispatch time: the
        // acceptor itself must advertise only the approved hybrid group.
        if provider.kx_groups.len() != 1
            || provider.kx_groups[0].name() != NamedGroup::X25519MLKEM768
        {
            return Err(AcceptorError::UnsupportedKeyExchange);
        }

        let trust_anchor_sha256: [u8; 32] = Sha256::digest(trust_anchor.as_ref()).into();
        let mut roots = RootCertStore::empty();
        roots.add(trust_anchor).map_err(|_| AcceptorError::InvalidTrustAnchor)?;

        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .map_err(|_| AcceptorError::InvalidTrustAnchor)?;

        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(AcceptorError::InvalidServerConfig)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_chain, server_key)
            .map_err(AcceptorError::InvalidServerConfig)?;

        Ok(Self {
            config: Arc::new(config),
            profile: VerifierProfile {
                id: profile_id,
                version: profile_version,
                tenant_id,
                environment,
                trust_anchor_sha256,
            },
        })
    }

    /// The returned connection is inseparably associated with this acceptor's
    /// verifier profile; there is no API to supply a profile at connection time.
    pub fn accept(&self) -> Result<AuthenticatedWorkloadConnection, AcceptorError> {
        let connection = ServerConnection::new(Arc::clone(&self.config))
            .map_err(AcceptorError::InvalidConnection)?;
        Ok(AuthenticatedWorkloadConnection {
            connection,
            profile: self.profile.clone(),
        })
    }
}

/// Opaque connection evidence. Its fields and constructor remain private.
pub struct AuthenticatedWorkloadConnection {
    connection: ServerConnection,
    profile: VerifierProfile,
}

impl AuthenticatedWorkloadConnection {
    #[cfg(test)]
    pub(crate) fn set_test_profile(
        &mut self,
        tenant_id: String,
        environment: String,
        profile_id: String,
        profile_version: u64,
        trust_anchor_sha256: [u8; 32],
    ) {
        self.profile = VerifierProfile {
            id: profile_id,
            version: profile_version,
            tenant_id,
            environment,
            trust_anchor_sha256,
        };
    }

    #[cfg(test)]
    pub(crate) fn from_test_connection(
        connection: ServerConnection,
        tenant_id: String,
        environment: String,
        profile_id: String,
        profile_version: u64,
        trust_anchor_sha256: [u8; 32],
    ) -> Self {
        Self {
            connection,
            profile: VerifierProfile {
                id: profile_id,
                version: profile_version,
                tenant_id,
                environment,
                trust_anchor_sha256,
            },
        }
    }

    pub fn is_handshaking(&self) -> bool { self.connection.is_handshaking() }

    pub fn complete_io<S: std::io::Read + std::io::Write>(
        &mut self,
        stream: &mut S,
    ) -> std::io::Result<(usize, usize)> {
        self.connection.complete_io(stream)
    }

    pub fn verifier_profile(&self) -> &VerifierProfile { &self.profile }

    pub(crate) fn peer_identity(&self) -> Result<(String, Vec<u8>), ConnectionReject> {
        self.validate_hybrid_mtls()?;
        let leaf = self.connection.peer_certificates().and_then(|chain| chain.first()).ok_or(ConnectionReject::MissingPeerCertificate)?;
        let (remaining, certificate) = x509_parser::prelude::X509Certificate::from_der(leaf.as_ref()).map_err(|_| ConnectionReject::InvalidPeerCertificate)?;
        if !remaining.is_empty() { return Err(ConnectionReject::InvalidPeerCertificate); }
        // Require exactly one SAN extension and exactly one DNS GeneralName.
        // URI/IP/email/other SAN entries are rejected; they are never silently
        // filtered out or converted into DNS workload identities.
        let san_extensions: Vec<_> = certificate.extensions().iter()
            .filter(|extension| extension.oid.to_id_string() == "2.5.29.17")
            .collect();
        if san_extensions.len() != 1 {
            return Err(ConnectionReject::InvalidPeerCertificate);
        }
        let san = match san_extensions[0].parsed_extension() {
            x509_parser::prelude::ParsedExtension::SubjectAlternativeName(value) => value,
            _ => return Err(ConnectionReject::InvalidPeerCertificate),
        };
        let mut dns_names = Vec::new();
        for general_name in &san.general_names {
            match general_name {
                x509_parser::prelude::GeneralName::DNSName(value) => dns_names.push(*value),
                _ => return Err(ConnectionReject::InvalidPeerCertificate),
            }
        }
        if dns_names.len() != 1 {
            return Err(ConnectionReject::InvalidPeerCertificate);
        }
        let name = dns_names[0];
        let labels: Vec<&str> = name.split('.').collect();
        if name.is_empty()
            || name.len() > 253
            || name != name.to_ascii_lowercase()
            || labels.len() < 2
            || labels.iter().any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err(ConnectionReject::InvalidPeerCertificate);
        }
        Ok((name.to_owned(), Sha256::digest(leaf.as_ref()).to_vec()))
    }

    /// Available only after a completed mandatory-mTLS handshake with the
    /// required TLS profile. The profile metadata came from the owning acceptor.
    pub fn validate_hybrid_mtls(&self) -> Result<(), ConnectionReject> {
        if self.connection.is_handshaking() {
            return Err(ConnectionReject::HandshakeIncomplete);
        }
        if self.connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || self.connection.negotiated_key_exchange_group().map(|g| g.name())
                != Some(NamedGroup::X25519MLKEM768)
        {
            return Err(ConnectionReject::WrongTlsProfile);
        }
        if self.connection.peer_certificates().is_none_or(|chain| chain.is_empty()) {
            return Err(ConnectionReject::MissingPeerCertificate);
        }
        Ok(())
    }

    pub fn peer_chain_len(&self) -> Result<usize, ConnectionReject> {
        self.validate_hybrid_mtls()?;
        Ok(self.connection.peer_certificates().expect("validated peer chain").len())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionReject {
    HandshakeIncomplete,
    WrongTlsProfile,
    MissingPeerCertificate,
    InvalidPeerCertificate,
}


#[cfg(test)]
mod profile_selection_tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    fn acceptor(version: u64) -> WorkloadTlsAcceptor {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("server certificate");
        let certificate = identity.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            identity.key_pair.serialize_der(),
        ));
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        WorkloadTlsAcceptor::new(
            "prod-workloads".into(),
            version,
            "tenant-a".into(),
            "prod".into(),
            certificate.clone(),
            vec![certificate],
            key,
            Arc::new(provider),
        ).expect("valid acceptor")
    }

    #[test]
    fn acceptor_pins_exact_profile_version_and_context_to_connection() {
        let old = acceptor(1);
        let replacement = acceptor(2);

        let old_connection = old.accept().expect("old profile connection");
        let replacement_connection = replacement.accept().expect("replacement profile connection");

        let old_profile = old_connection.verifier_profile();
        let new_profile = replacement_connection.verifier_profile();

        assert_eq!(old_profile.id(), "prod-workloads");
        assert_eq!(old_profile.version(), 1);
        assert_eq!(old_profile.tenant_id(), "tenant-a");
        assert_eq!(old_profile.environment(), "prod");

        assert_eq!(new_profile.id(), "prod-workloads");
        assert_eq!(new_profile.version(), 2);
        assert_eq!(new_profile.tenant_id(), "tenant-a");
        assert_eq!(new_profile.environment(), "prod");

        // The replacement acceptor cannot mutate or rebind an already-created
        // connection: the old connection continues to carry version 1.
        assert_eq!(old_connection.verifier_profile().version(), 1);
        assert_ne!(
            old_profile.trust_anchor_sha256(),
            new_profile.trust_anchor_sha256(),
            "independently generated trust anchors must remain distinct"
        );
    }

    #[test]
    fn acceptor_rejects_zero_profile_version() {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("server certificate");
        let certificate = identity.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            identity.key_pair.serialize_der(),
        ));
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];

        let result = WorkloadTlsAcceptor::new(
            "prod-workloads".into(),
            0,
            "tenant-a".into(),
            "prod".into(),
            certificate.clone(),
            vec![certificate],
            key,
            Arc::new(provider),
        );
        assert!(matches!(result, Err(AcceptorError::InvalidProfile)));
    }
}
