//! Runtime workload identity resolution for the isolated AEGIS-PQ experiment.
//!
//! The TLS connection must have completed TLS 1.3 with mandatory client-certificate
//! verification configured by the server. The caller must supply a tenant context
//! derived from a trusted server-side routing/authentication boundary, never from
//! request fields, model output, or worker/job metadata. Registry state is read from
//! PostgreSQL on every call; no positive identity or revocation cache is used.
//!
//! This is experimental integration code, not a production PKI or deployment.

use rustls::{NamedGroup, ProtocolVersion, pki_types::CertificateDer, server::ServerConnection};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

#[derive(Clone, Debug)]
pub struct VerifiedTenantContext {
    tenant_id: String,
}

impl VerifiedTenantContext {
    /// Only trusted in-crate authentication/routing code may construct this value.
    /// Never expose this constructor through an untrusted API or deserializer.
    pub(crate) fn from_verified_server_context(tenant_id: String) -> Result<Self, IdentityError> {
        if tenant_id.trim().is_empty() {
            return Err(IdentityError::InvalidTrustedContext);
        }
        Ok(Self { tenant_id })
    }

    pub(crate) fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
}

/// Certificate-derived evidence extracted only from a completed TLS server
/// connection. It is not an authorization decision; registry state must still
/// be checked inside the privileged dispatch transaction.
pub(crate) struct WorkloadPeerEvidence {
    pub(crate) dns_san: String,
    pub(crate) leaf_fingerprint: Vec<u8>,
    pub(crate) presented_chain_fingerprints: Vec<Vec<u8>>,
}

pub(crate) fn peer_evidence(
    connection: &ServerConnection,
) -> Result<WorkloadPeerEvidence, IdentityError> {
    if connection.is_handshaking() {
        return Err(IdentityError::IncompleteHandshake);
    }
    if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || connection
            .negotiated_key_exchange_group()
            .map(|group| group.name())
            != Some(NamedGroup::X25519MLKEM768)
    {
        return Err(IdentityError::WrongTlsProfile);
    }
    let chain = connection
        .peer_certificates()
        .filter(|certificates| !certificates.is_empty())
        .ok_or(IdentityError::MissingPeerCertificate)?;
    let leaf = &chain[0];
    Ok(WorkloadPeerEvidence {
        dns_san: canonical_dns_san(leaf)?,
        leaf_fingerprint: sha256(leaf.as_ref()).to_vec(),
        presented_chain_fingerprints: chain
            .iter()
            .map(|certificate| sha256(certificate.as_ref()).to_vec())
            .collect(),
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedWorkloadPrincipal {
    pub tenant_id: String,
    pub workload_id: String,
    pub subject_id: String,
    pub environment: String,
    pub leaf_certificate_sha256: [u8; 32],
}

#[derive(Debug)]
pub enum IdentityError {
    InvalidTrustedContext,
    IncompleteHandshake,
    WrongTlsProfile,
    MissingPeerCertificate,
    InvalidCertificate,
    MissingOrAmbiguousDnsSan,
    InvalidDnsSan,
    RegistryRejected,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for IdentityError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn canonical_dns_san(leaf: &CertificateDer<'_>) -> Result<String, IdentityError> {
    let (remaining, certificate) =
        X509Certificate::from_der(leaf.as_ref()).map_err(|_| IdentityError::InvalidCertificate)?;
    if !remaining.is_empty() {
        return Err(IdentityError::InvalidCertificate);
    }
    // Match the authenticated-connection parser exactly: require one SAN
    // extension containing exactly one DNS GeneralName. Do not silently ignore
    // URI, IP, email, or other SAN identities when deriving a workload name.
    let san_extensions: Vec<_> = certificate
        .extensions()
        .iter()
        .filter(|extension| extension.oid.to_id_string() == "2.5.29.17")
        .collect();
    if san_extensions.len() != 1 {
        return Err(IdentityError::MissingOrAmbiguousDnsSan);
    }
    let san = match san_extensions[0].parsed_extension() {
        x509_parser::prelude::ParsedExtension::SubjectAlternativeName(value) => value,
        _ => return Err(IdentityError::InvalidCertificate),
    };
    let mut dns_names = Vec::new();
    for general_name in &san.general_names {
        match general_name {
            GeneralName::DNSName(value) => dns_names.push(*value),
            _ => return Err(IdentityError::InvalidDnsSan),
        }
    }
    if dns_names.len() != 1 {
        return Err(IdentityError::MissingOrAmbiguousDnsSan);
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
        return Err(IdentityError::InvalidDnsSan);
    }
    Ok(name.to_owned())
}

async fn set_tenant(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
) -> Result<(), sqlx::Error> {
    if tenant_id.trim().is_empty() {
        return Err(sqlx::Error::Protocol(
            "trusted tenant context is empty".into(),
        ));
    }
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub struct PostgresWorkloadIdentityRepository {
    pool: PgPool,
}

impl PostgresWorkloadIdentityRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Resolve a completed, certificate-authenticated TLS peer against current
    /// tenant-scoped registry state. Every invocation opens a transaction and
    /// reads issuer, workload, and leaf-certificate status/validity from the DB.
    ///
    /// expected_environment must come from trusted deployment configuration.
    /// The registered issuer fingerprint must occur in the peer-presented chain;
    /// deployments that omit the trust anchor from that chain fail closed and
    /// need a separately reviewed trust-anchor binding design.
    pub async fn resolve_authenticated_peer(
        &self,
        tenant: &VerifiedTenantContext,
        connection: &ServerConnection,
        expected_environment: &str,
    ) -> Result<VerifiedWorkloadPrincipal, IdentityError> {
        if connection.is_handshaking() {
            return Err(IdentityError::IncompleteHandshake);
        }
        if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || connection
                .negotiated_key_exchange_group()
                .map(|group| group.name())
                != Some(NamedGroup::X25519MLKEM768)
        {
            return Err(IdentityError::WrongTlsProfile);
        }

        let chain = connection
            .peer_certificates()
            .filter(|certificates| !certificates.is_empty())
            .ok_or(IdentityError::MissingPeerCertificate)?;
        let leaf = &chain[0];
        let dns_san = canonical_dns_san(leaf)?;
        let leaf_fingerprint = sha256(leaf.as_ref());
        let presented_chain_fingerprints: Vec<Vec<u8>> = chain
            .iter()
            .map(|certificate| sha256(certificate.as_ref()).to_vec())
            .collect();

        let mut tx = self.pool.begin().await?;
        set_tenant(&mut tx, &tenant.tenant_id).await?;

        // Authoritative per-request check: no positive identity or revocation
        // cache may override a disabled/revoked issuer, workload, or certificate.
        let row = sqlx::query_as::<_, (String, String)>(
            "SELECT wi.workload_id, wi.principal_subject_id \
             FROM aegis_authority.workload_certificates AS wc \
             JOIN aegis_authority.workload_identities AS wi \
               ON wi.tenant_id = wc.tenant_id AND wi.workload_id = wc.workload_id \
              AND wi.environment = wc.environment AND wi.dns_san = wc.dns_san \
             JOIN aegis_authority.workload_trust_issuers AS issuer \
               ON issuer.tenant_id = wc.tenant_id AND issuer.issuer_id = wc.issuer_id \
              AND issuer.environment = wc.environment \
             WHERE wc.tenant_id = $1 AND wc.environment = $2 AND wc.dns_san = $3 \
               AND wc.certificate_fingerprint = $4 \
               AND issuer.certificate_fingerprint = ANY($5::bytea[]) \
               AND wc.status = 'active' AND wi.status = 'active' AND issuer.status = 'active' \
               AND wc.certificate_not_before <= clock_timestamp() \
               AND wc.certificate_not_after > clock_timestamp() \
               AND wc.registration_not_before <= clock_timestamp() \
               AND wc.registration_not_after > clock_timestamp() \
               AND issuer.not_before <= clock_timestamp() AND issuer.not_after > clock_timestamp()",
        )
        .bind(&tenant.tenant_id)
        .bind(expected_environment)
        .bind(&dns_san)
        .bind(leaf_fingerprint.to_vec())
        .bind(presented_chain_fingerprints)
        .fetch_optional(&mut *tx)
        .await?;

        let (workload_id, subject_id) = row.ok_or(IdentityError::RegistryRejected)?;
        tx.commit().await?;
        Ok(VerifiedWorkloadPrincipal {
            tenant_id: tenant.tenant_id.clone(),
            workload_id,
            subject_id,
            environment: expected_environment.to_owned(),
            leaf_certificate_sha256: leaf_fingerprint,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sha256_for_test(bytes: &[u8]) -> Vec<u8> {
        sha256(bytes).to_vec()
    }

    #[test]
    fn rejects_empty_trusted_tenant_context() {
        assert!(matches!(
            VerifiedTenantContext::from_verified_server_context(" ".to_owned()),
            Err(IdentityError::InvalidTrustedContext)
        ));
    }

    #[test]
    fn extracts_only_one_canonical_dns_san_from_der_certificate() {
        let identity =
            rcgen::generate_simple_self_signed(vec!["worker.prod.workloads.example".to_owned()])
                .expect("generate certificate");
        let cert: CertificateDer<'static> = identity.cert.der().clone();
        assert_eq!(
            canonical_dns_san(&cert).expect("canonical SAN"),
            "worker.prod.workloads.example"
        );
    }

    #[test]
    fn rejects_wildcard_and_noncanonical_sans() {
        for san in [
            "*.prod.workloads.example",
            "Worker.prod.workloads.example",
            "worker.prod.workloads.example.",
            "-worker.prod.workloads.example",
            "worker-.prod.workloads.example",
            "worker..prod.workloads.example",
            "worker_prod.workloads.example",
        ] {
            let identity = rcgen::generate_simple_self_signed(vec![san.to_owned()])
                .expect("generate certificate");
            let cert: CertificateDer<'static> = identity.cert.der().clone();
            assert!(
                matches!(canonical_dns_san(&cert), Err(IdentityError::InvalidDnsSan)),
                "must reject {san}"
            );
        }
    }

    #[test]
    fn rejects_mixed_dns_and_uri_san_certificate() {
        let mut params = rcgen::CertificateParams::new(vec![
            "worker.prod.workloads.example".to_owned(),
        ])
        .expect("certificate params");
        params.subject_alt_names.push(rcgen::SanType::URI(
            rcgen::Ia5String::try_from("spiffe://workloads.example/worker")
                .expect("valid URI SAN"),
        ));
        let key_pair = rcgen::KeyPair::generate().expect("generate key pair");
        let identity = params.self_signed(&key_pair).expect("self-sign certificate");
        let cert: CertificateDer<'static> = identity.der().clone();

        assert!(matches!(
            canonical_dns_san(&cert),
            Err(IdentityError::InvalidDnsSan)
        ));
    }

    pub(crate) fn authenticated_hybrid_peer() -> (ServerConnection, Vec<u8>) {
        use rustls::{
            ClientConfig, ClientConnection, RootCertStore, ServerConfig,
            pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
            server::WebPkiClientVerifier,
        };
        use std::{
            net::{TcpListener, TcpStream},
            sync::Arc,
            thread,
        };

        let server_identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("server certificate");
        let server_cert: CertificateDer<'static> = server_identity.cert.der().clone();
        let client_identity =
            rcgen::generate_simple_self_signed(vec!["worker.prod.workloads.example".to_owned()])
                .expect("client certificate");
        let client_cert: CertificateDer<'static> = client_identity.cert.der().clone();
        let client_der = client_cert.as_ref().to_vec();
        let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            client_identity.key_pair.serialize_der(),
        ));

        let mut server_roots = RootCertStore::empty();
        server_roots.add(server_cert.clone()).expect("server root");
        let mut client_roots = RootCertStore::empty();
        client_roots.add(client_cert.clone()).expect("client root");
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let provider = Arc::new(provider);
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            provider.clone(),
        )
        .build()
        .expect("mandatory mTLS verifier");
        let server_config = Arc::new(
            ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    vec![server_cert],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        server_identity.key_pair.serialize_der(),
                    )),
                )
                .expect("server config"),
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept client");
            let mut connection =
                ServerConnection::new(server_config).expect("server connection");
            while connection.is_handshaking() {
                connection.complete_io(&mut tcp).expect("server handshake");
            }
            connection
        });
        let mut tcp = TcpStream::connect(address).expect("connect");
        let client_config = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_root_certificates(server_roots)
                .with_client_auth_cert(
                    vec![client_cert],
                    client_key,
                )
                .expect("client mTLS config"),
        );
        let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
        let mut client = ClientConnection::new(client_config, server_name)
            .expect("client connection");
        while client.is_handshaking() {
            client.complete_io(&mut tcp).expect("client handshake");
        }
        drop(client);
        drop(tcp);
        (server.join().expect("server thread"), client_der)
    }

    #[tokio::test]
    async fn postgres_revocation_is_checked_on_each_resolution() {
        use sqlx::postgres::PgPoolOptions;
        use uuid::Uuid;

        let Ok(database_url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .expect("connect test PostgreSQL");
        let (connection, client_der) = authenticated_hybrid_peer();
        let tenant_id = format!("runtime-tenant-{}", Uuid::new_v4());
        let issuer_id = Uuid::new_v4().to_string();
        let workload_id = Uuid::new_v4().to_string();
        let certificate_id = Uuid::new_v4().to_string();
        let fingerprint = sha256(&client_der);
        let tenant = VerifiedTenantContext::from_verified_server_context(tenant_id.clone())
            .expect("trusted test tenant context");

        let mut tx = pool.begin().await.expect("begin registry fixture");
        set_tenant(&mut tx, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers \
             (tenant_id, issuer_id, environment, trust_domain, issuer_name, certificate_fingerprint, status, not_before, not_after, created_by) \
             VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')",
        )
        .bind(&tenant_id)
        .bind(&issuer_id)
        .bind(fingerprint.to_vec())
        .execute(&mut *tx)
        .await
        .expect("insert issuer");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities \
             (tenant_id, workload_id, principal_subject_id, environment, dns_san, status, created_by) \
             VALUES ($1,$2,'worker-service','prod','worker.prod.workloads.example','active','test')",
        )
        .bind(&tenant_id)
        .bind(&workload_id)
        .execute(&mut *tx)
        .await
        .expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates \
             (tenant_id, certificate_id, workload_id, issuer_id, environment, dns_san, certificate_serial_hex, certificate_fingerprint, certificate_not_before, certificate_not_after, registration_not_before, registration_not_after, status, activated_at, created_by) \
             VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '55 minutes','active',clock_timestamp(),'test')",
        )
        .bind(&tenant_id)
        .bind(&certificate_id)
        .bind(&workload_id)
        .bind(&issuer_id)
        .bind(fingerprint.to_vec())
        .execute(&mut *tx)
        .await
        .expect("insert certificate");
        tx.commit().await.expect("commit registry fixture");

        let repository = PostgresWorkloadIdentityRepository::new(pool.clone());
        let resolved = repository
            .resolve_authenticated_peer(&tenant, &connection, "prod")
            .await
            .expect("active identity resolves");
        assert_eq!(resolved.tenant_id, tenant_id);
        assert_eq!(resolved.workload_id, workload_id);
        assert_eq!(resolved.subject_id, "worker-service");

        let other_tenant =
            VerifiedTenantContext::from_verified_server_context("different-tenant".to_owned())
                .expect("trusted other tenant context");
        assert!(matches!(
            repository
                .resolve_authenticated_peer(&other_tenant, &connection, "prod")
                .await,
            Err(IdentityError::RegistryRejected)
        ));

        let mut revoke = pool.begin().await.expect("begin revocation");
        set_tenant(&mut revoke, &tenant_id).await.expect("set revoke tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_certificates \
             SET status='revoked', revoked_at=clock_timestamp(), updated_at=clock_timestamp() \
             WHERE tenant_id=$1 AND certificate_id=$2",
        )
        .bind(&tenant_id)
        .bind(&certificate_id)
        .execute(&mut *revoke)
        .await
        .expect("revoke certificate");
        revoke.commit().await.expect("commit revocation");

        assert!(matches!(
            repository
                .resolve_authenticated_peer(&tenant, &connection, "prod")
                .await,
            Err(IdentityError::RegistryRejected)
        ), "revocation must be observed on the next resolution");

        let mut cleanup = pool.begin().await.expect("begin cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id)
            .execute(&mut *cleanup).await.expect("delete test certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id)
            .execute(&mut *cleanup).await.expect("delete test workload");
        sqlx::query("DELETE FROM aegis_authority.workload_trust_issuers WHERE tenant_id=$1 AND issuer_id=$2")
            .bind(&tenant_id).bind(&issuer_id)
            .execute(&mut *cleanup).await.expect("delete test issuer");
        cleanup.commit().await.expect("commit cleanup");
        pool.close().await;
    }

}
