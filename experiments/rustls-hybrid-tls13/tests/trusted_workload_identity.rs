//! Test-only trusted workload identity extraction from an authenticated TLS peer.
//!
//! This deliberately accepts a completed rustls server connection, not caller-
//! supplied SAN strings. rustls must have completed certificate-path validation
//! under a configured client-certificate verifier before this boundary is called.
//! This harness does not establish production PKI, revocation, or registry storage.

use std::collections::HashMap;

use rustls::{pki_types::CertificateDer, server::ServerConnection, ProtocolVersion};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

#[derive(Clone, Debug, Eq, PartialEq)]
struct Principal {
    tenant: String,
    subject: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WorkloadBinding {
    principal: Principal,
    environment: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum IdentityReject {
    HandshakeIncomplete,
    MissingPeerCertificate,
    MissingOrMultipleDnsNames,
    InvalidCertificate,
    InvalidDnsName,
    UnknownWorkload,
    WrongEnvironment,
    WrongTlsProfile,
}

fn map_authenticated_peer(
    connection: &ServerConnection,
    expected_environment: &str,
    registry: &HashMap<String, WorkloadBinding>,
) -> Result<Principal, IdentityReject> {
    if connection.is_handshaking() {
        return Err(IdentityReject::HandshakeIncomplete);
    }
    if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || connection
            .negotiated_key_exchange_group()
            .map(|group| group.name())
            != Some(rustls::NamedGroup::X25519MLKEM768)
    {
        return Err(IdentityReject::WrongTlsProfile);
    }

    let chain = connection
        .peer_certificates()
        .filter(|chain| !chain.is_empty())
        .ok_or(IdentityReject::MissingPeerCertificate)?;
    let leaf: &CertificateDer<'_> = &chain[0];
    let (remaining, certificate) =
        X509Certificate::from_der(leaf.as_ref()).map_err(|_| IdentityReject::InvalidCertificate)?;
    if !remaining.is_empty() {
        return Err(IdentityReject::InvalidCertificate);
    }

    let san = certificate
        .subject_alternative_name()
        .map_err(|_| IdentityReject::InvalidCertificate)?
        .ok_or(IdentityReject::MissingOrMultipleDnsNames)?;
    let dns_names: Vec<&str> = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(value) => Some(*value),
            _ => None,
        })
        .collect();
    if dns_names.len() != 1 {
        return Err(IdentityReject::MissingOrMultipleDnsNames);
    }

    let dns_name = dns_names[0];
    if dns_name.is_empty()
        || dns_name.contains('*')
        || dns_name.ends_with('.')
        || dns_name != dns_name.to_ascii_lowercase()
        || !dns_name.contains('.')
    {
        return Err(IdentityReject::InvalidDnsName);
    }

    let binding = registry
        .get(dns_name)
        .ok_or(IdentityReject::UnknownWorkload)?;
    if binding.environment != expected_environment {
        return Err(IdentityReject::WrongEnvironment);
    }
    Ok(binding.principal.clone())
}

fn registry() -> HashMap<String, WorkloadBinding> {
    HashMap::from([(
        "payments.prod.workloads.example".to_owned(),
        WorkloadBinding {
            principal: Principal {
                tenant: "tenant-internal".to_owned(),
                subject: "payments-service".to_owned(),
            },
            environment: "prod".to_owned(),
        },
    )])
}

fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    std::sync::Arc::new(provider)
}

fn authenticated_server_connection(client_dns_names: Vec<String>) -> ServerConnection {
    use rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        server::WebPkiClientVerifier,
    };
    use std::{net::{TcpListener, TcpStream}, sync::Arc, thread};

    let server_identity =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate server identity");
    let server_cert: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));
    let client_identity =
        rcgen::generate_simple_self_signed(client_dns_names).expect("generate client identity");
    let client_cert = client_identity.cert.der().clone();
    let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_identity.key_pair.serialize_der(),
    ));

    let mut server_roots = RootCertStore::empty();
    server_roots.add(server_cert.clone()).expect("trust server cert");
    let mut client_roots = RootCertStore::empty();
    client_roots.add(client_cert.clone()).expect("trust client cert");

    let provider = provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        provider.clone(),
    )
    .build()
    .expect("mandatory client certificate verifier");
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server_cert], server_key)
            .expect("server config"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let address = listener.local_addr().expect("listener address");
    let server = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        let mut connection =
            ServerConnection::new(server_config).expect("server TLS connection");
        while connection.is_handshaking() {
            connection.complete_io(&mut tcp).expect("server handshake");
        }
        connection
    });

    let mut tcp = TcpStream::connect(address).expect("connect");
    let server_name = rustls::pki_types::ServerName::try_from("localhost".to_owned())
        .expect("server name");
    let client_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(server_roots)
            .with_client_auth_cert(vec![client_cert], client_key)
            .expect("client config"),
    );
    let mut client =
        rustls::ClientConnection::new(client_config, server_name).expect("client connection");
    while client.is_handshaking() {
        client.complete_io(&mut tcp).expect("client handshake");
    }
    drop(client);
    drop(tcp);
    server.join().expect("join server")
}

#[test]
fn derives_principal_from_leaf_certificate_san_after_authenticated_hybrid_mtls() {
    let connection = authenticated_server_connection(vec![
        "payments.prod.workloads.example".to_owned(),
    ]);
    assert_eq!(
        map_authenticated_peer(&connection, "prod", &registry()),
        Ok(Principal {
            tenant: "tenant-internal".to_owned(),
            subject: "payments-service".to_owned(),
        })
    );
}

#[test]
fn rejects_unknown_workload_even_when_certificate_chain_is_trusted() {
    let connection = authenticated_server_connection(vec![
        "unknown.prod.workloads.example".to_owned(),
    ]);
    assert_eq!(
        map_authenticated_peer(&connection, "prod", &registry()),
        Err(IdentityReject::UnknownWorkload)
    );
}

#[test]
fn rejects_wrong_environment_and_ambiguous_dns_sans() {
    let connection = authenticated_server_connection(vec![
        "payments.prod.workloads.example".to_owned(),
    ]);
    assert_eq!(
        map_authenticated_peer(&connection, "staging", &registry()),
        Err(IdentityReject::WrongEnvironment)
    );

    let ambiguous = authenticated_server_connection(vec![
        "payments.prod.workloads.example".to_owned(),
        "other.prod.workloads.example".to_owned(),
    ]);
    assert_eq!(
        map_authenticated_peer(&ambiguous, "prod", &registry()),
        Err(IdentityReject::MissingOrMultipleDnsNames)
    );
}

#[test]
fn rejects_wildcard_and_noncanonical_san_values() {
    for name in [
        "*.prod.workloads.example",
        "Payments.prod.workloads.example",
        "payments.prod.workloads.example.",
    ] {
        let connection = authenticated_server_connection(vec![name.to_owned()]);
        assert_eq!(
            map_authenticated_peer(&connection, "prod", &registry()),
            Err(IdentityReject::InvalidDnsName),
            "must reject {name}"
        );
    }
}
