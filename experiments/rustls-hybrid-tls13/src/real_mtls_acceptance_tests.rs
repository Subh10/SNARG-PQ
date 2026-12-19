//! Real rustls TLS 1.3 hybrid mandatory-mTLS acceptance tests.
//!
//! These tests exercise certificates obtained from completed server-side
//! handshakes. They are lab tests and do not establish production PKI readiness.

use std::{io, net::{TcpListener, TcpStream}, sync::Arc, thread};

use rustls::{
    ClientConfig, ClientConnection, RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use crate::authenticated_workload_connection::{ConnectionReject, WorkloadTlsAcceptor};

fn hybrid_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

fn key(identity: &rcgen::CertifiedKey) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()))
}

fn client_config(
    server_certificate: CertificateDer<'static>,
    client_certificate: CertificateDer<'static>,
    client_key: PrivateKeyDer<'static>,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(server_certificate).expect("add server trust anchor");
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client profile")
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![client_certificate], client_key)
        .expect("configure mandatory client identity")
}

fn complete_client(
    connection: &mut ClientConnection,
    stream: &mut TcpStream,
) -> io::Result<()> {
    while connection.is_handshaking() {
        connection.complete_io(stream)?;
    }
    Ok(())
}

fn acceptor(
    client_trust_anchor: CertificateDer<'static>,
    server_identity: &rcgen::CertifiedKey,
) -> WorkloadTlsAcceptor {
    WorkloadTlsAcceptor::new(
        "prod-workloads".into(),
        1,
        "tenant-a".into(),
        "prod".into(),
        client_trust_anchor,
        vec![server_identity.cert.der().clone()],
        key(server_identity),
        hybrid_provider(),
    ).expect("construct pinned mandatory-mTLS acceptor")
}

#[test]
fn real_hybrid_mtls_handshake_extracts_identity_from_authenticated_peer() {
    let client_identity = rcgen::generate_simple_self_signed(vec![
        "payments.prod.workloads.example".to_owned(),
    ]).expect("generate client certificate");
    let server_identity = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
    ]).expect("generate server certificate");

    let client_certificate = client_identity.cert.der().clone();
    let server_certificate = server_identity.cert.der().clone();
    let acceptor = acceptor(client_certificate.clone(), &server_identity);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("listener address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut connection = acceptor.accept().expect("create acceptor-owned connection");
        while connection.is_handshaking() {
            connection.complete_io(&mut stream).expect("complete server handshake");
        }
        assert_eq!(connection.validate_hybrid_mtls(), Ok(()));
        connection.peer_identity()
    });

    let config = client_config(
        server_certificate,
        client_certificate,
        key(&client_identity),
        hybrid_provider(),
    );
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(config), server_name)
        .expect("create TLS client");
    let mut stream = TcpStream::connect(address).expect("connect to TLS acceptor");
    complete_client(&mut client, &mut stream).expect("complete client handshake");

    let (dns_name, fingerprint) = server.join().expect("join server")
        .expect("authenticated peer identity");
    assert_eq!(dns_name, "payments.prod.workloads.example");
    assert_eq!(fingerprint.len(), 32);
    assert_eq!(
        client.negotiated_key_exchange_group().expect("hybrid group").name(),
        rustls::NamedGroup::X25519MLKEM768,
    );
}

#[test]
fn real_hybrid_mtls_handshake_rejects_client_outside_pinned_trust_anchor() {
    let trusted_identity = rcgen::generate_simple_self_signed(vec![
        "trusted.prod.workloads.example".to_owned(),
    ]).expect("generate trusted client certificate");
    let untrusted_identity = rcgen::generate_simple_self_signed(vec![
        "untrusted.prod.workloads.example".to_owned(),
    ]).expect("generate untrusted client certificate");
    let server_identity = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
    ]).expect("generate server certificate");

    let acceptor = acceptor(
        trusted_identity.cert.der().clone(),
        &server_identity,
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("listener address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut connection = acceptor.accept().expect("create acceptor-owned connection");
        while connection.is_handshaking() {
            if let Err(error) = connection.complete_io(&mut stream) {
                return Err(error);
            }
        }
        connection.peer_identity().map_err(|_| {
            io::Error::new(io::ErrorKind::PermissionDenied, "unexpected peer identity")
        })
    });

    let config = client_config(
        server_identity.cert.der().clone(),
        untrusted_identity.cert.der().clone(),
        key(&untrusted_identity),
        hybrid_provider(),
    );
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(config), server_name)
        .expect("create TLS client");
    let mut stream = TcpStream::connect(address).expect("connect to TLS acceptor");
    let client_result = complete_client(&mut client, &mut stream);
    drop(stream);
    let server_result = server.join().expect("join server");
    assert!(client_result.is_err() || server_result.is_err(),
        "untrusted client certificate must not complete mandatory mTLS");
    assert!(server_result.is_err(),
        "server must reject a client chain outside its pinned trust anchor");
}

#[test]
fn identity_is_unavailable_before_handshake_completion() {
    let identity = rcgen::generate_simple_self_signed(vec!["payments.prod.workloads.example".to_owned()])
        .expect("generate client certificate");
    let server_identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate server certificate");
    let acceptor = acceptor(identity.cert.der().clone(), &server_identity);
    let connection = acceptor.accept().expect("create pending connection");
    assert_eq!(connection.validate_hybrid_mtls(), Err(ConnectionReject::HandshakeIncomplete));
}

#[test]
fn real_hybrid_mtls_handshake_rejects_expired_client_certificate() {
    let ca_key = rcgen::KeyPair::generate().expect("generate lab CA key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::new())
        .expect("create lab CA parameters");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_certificate = ca_params.self_signed(&ca_key).expect("self-sign lab CA");

    let leaf_key = rcgen::KeyPair::generate().expect("generate expired leaf key");
    let mut leaf_params = rcgen::CertificateParams::new(vec![
        "payments.prod.workloads.example".to_owned(),
    ]).expect("create expired leaf parameters");
    leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    leaf_params.not_after = rcgen::date_time_ymd(2020, 1, 2);
    let expired_certificate = leaf_params.signed_by(&leaf_key, &ca_certificate, &ca_key)
        .expect("sign expired workload certificate");
    let expired_identity = rcgen::CertifiedKey {
        cert: expired_certificate,
        key_pair: leaf_key,
    };
    let server_identity = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
    ]).expect("generate server certificate");

    let acceptor = acceptor(ca_certificate.der().clone(), &server_identity);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("listener address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut connection = acceptor.accept().expect("create acceptor-owned connection");
        while connection.is_handshaking() {
            if let Err(error) = connection.complete_io(&mut stream) {
                return Err(error);
            }
        }
        connection.peer_identity().map_err(|_| {
            io::Error::new(io::ErrorKind::PermissionDenied, "expired client certificate")
        })
    });

    let mut roots = RootCertStore::empty();
    roots.add(server_identity.cert.der().clone()).expect("add server trust anchor");
    let config = ClientConfig::builder_with_provider(hybrid_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client profile")
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![
                expired_identity.cert.der().clone(),
                ca_certificate.der().clone(),
            ],
            key(&expired_identity),
        ).expect("configure expired client chain");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(config), server_name)
        .expect("create TLS client with expired identity");
    let mut stream = TcpStream::connect(address).expect("connect to TLS acceptor");
    let client_result = complete_client(&mut client, &mut stream);
    drop(stream);
    let server_result = server.join().expect("join server");
    assert!(client_result.is_err() || server_result.is_err(),
        "mandatory mTLS must reject an expired client certificate");
    assert!(server_result.is_err(),
        "server must not expose workload identity from an expired client certificate");
}


#[test]
fn real_hybrid_mtls_handshake_rejects_ambiguous_multiple_dns_sans() {
    let client_identity = rcgen::generate_simple_self_signed(vec![
        "payments.prod.workloads.example".to_owned(),
        "admin.prod.workloads.example".to_owned(),
    ]).expect("generate client certificate with multiple DNS SANs");
    let server_identity = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
    ]).expect("generate server certificate");

    let client_certificate = client_identity.cert.der().clone();
    let acceptor = acceptor(client_certificate.clone(), &server_identity);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("listener address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut connection = acceptor.accept().expect("create acceptor-owned connection");
        while connection.is_handshaking() {
            connection.complete_io(&mut stream).expect("complete server handshake");
        }
        assert_eq!(connection.validate_hybrid_mtls(), Ok(()));
        connection.peer_identity()
    });

    let config = client_config(
        server_identity.cert.der().clone(),
        client_certificate,
        key(&client_identity),
        hybrid_provider(),
    );
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(config), server_name)
        .expect("create TLS client");
    let mut stream = TcpStream::connect(address).expect("connect to TLS acceptor");
    complete_client(&mut client, &mut stream).expect("complete authenticated TLS handshake");

    let identity_result = server.join().expect("join server");
    assert!(identity_result.is_err(),
        "authenticated TLS peer with ambiguous DNS SANs must not yield a workload identity");
}

#[test]
fn real_hybrid_mtls_handshake_rejects_client_without_certificate() {
    let trusted_identity = rcgen::generate_simple_self_signed(vec![
        "payments.prod.workloads.example".to_owned(),
    ]).expect("generate trusted client certificate");
    let server_identity = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
    ]).expect("generate server certificate");

    let acceptor = acceptor(trusted_identity.cert.der().clone(), &server_identity);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("listener address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut connection = acceptor.accept().expect("create acceptor-owned connection");
        while connection.is_handshaking() {
            if let Err(error) = connection.complete_io(&mut stream) {
                return Err(error);
            }
        }
        connection.peer_identity().map_err(|_| {
            io::Error::new(io::ErrorKind::PermissionDenied, "client certificate required")
        })
    });

    let mut roots = RootCertStore::empty();
    roots.add(server_identity.cert.der().clone()).expect("add server trust anchor");
    let config = ClientConfig::builder_with_provider(hybrid_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client profile")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(config), server_name)
        .expect("create TLS client without client identity");
    let mut stream = TcpStream::connect(address).expect("connect to TLS acceptor");
    let client_result = complete_client(&mut client, &mut stream);
    drop(stream);
    let server_result = server.join().expect("join server");
    assert!(client_result.is_err() || server_result.is_err(),
        "mandatory mTLS must reject a client without a certificate");
    assert!(server_result.is_err(),
        "server must not expose an identity without a client certificate");
}


#[test]
fn real_hybrid_mtls_handshake_rejects_uri_only_spiffe_identity() {
    let client_key = rcgen::KeyPair::generate().expect("generate client key");
    let mut client_params = rcgen::CertificateParams::new(Vec::new())
        .expect("create URI-only client certificate parameters");
    client_params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::Ia5String::try_from("spiffe://example.org/workload/payments")
            .expect("valid SPIFFE URI SAN"),
    ));
    let client_certificate = client_params.self_signed(&client_key)
        .expect("self-sign URI-only client certificate");
    let client_identity = rcgen::CertifiedKey {
        cert: client_certificate,
        key_pair: client_key,
    };
    let server_identity = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
    ]).expect("generate server certificate");

    let client_der = client_identity.cert.der().clone();
    let acceptor = acceptor(client_der.clone(), &server_identity);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("listener address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut connection = acceptor.accept().expect("create acceptor-owned connection");
        while connection.is_handshaking() {
            connection.complete_io(&mut stream).expect("complete server handshake");
        }
        assert_eq!(connection.validate_hybrid_mtls(), Ok(()));
        connection.peer_identity()
    });

    let config = client_config(
        server_identity.cert.der().clone(),
        client_der,
        key(&client_identity),
        hybrid_provider(),
    );
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(config), server_name)
        .expect("create TLS client");
    let mut stream = TcpStream::connect(address).expect("connect to TLS acceptor");
    complete_client(&mut client, &mut stream).expect("complete authenticated TLS handshake");

    let identity_result = server.join().expect("join server");
    assert!(identity_result.is_err(),
        "URI-only SPIFFE identity must not be silently converted to a DNS workload identity");
}


#[test]
fn real_hybrid_mtls_handshake_rejects_not_yet_valid_client_certificate() {
    let ca_key = rcgen::KeyPair::generate().expect("generate lab CA key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::new())
        .expect("create lab CA parameters");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_certificate = ca_params.self_signed(&ca_key).expect("self-sign lab CA");

    let leaf_key = rcgen::KeyPair::generate().expect("generate future leaf key");
    let mut leaf_params = rcgen::CertificateParams::new(vec![
        "payments.prod.workloads.example".to_owned(),
    ]).expect("create future leaf parameters");
    leaf_params.not_before = rcgen::date_time_ymd(2035, 1, 1);
    leaf_params.not_after = rcgen::date_time_ymd(2035, 1, 2);
    let future_certificate = leaf_params.signed_by(&leaf_key, &ca_certificate, &ca_key)
        .expect("sign not-yet-valid workload certificate");
    let future_identity = rcgen::CertifiedKey {
        cert: future_certificate,
        key_pair: leaf_key,
    };
    let server_identity = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
    ]).expect("generate server certificate");

    let acceptor = acceptor(ca_certificate.der().clone(), &server_identity);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("listener address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut connection = acceptor.accept().expect("create acceptor-owned connection");
        while connection.is_handshaking() {
            if let Err(error) = connection.complete_io(&mut stream) {
                return Err(error);
            }
        }
        connection.peer_identity().map_err(|_| {
            io::Error::new(io::ErrorKind::PermissionDenied, "not-yet-valid client certificate")
        })
    });

    let mut roots = RootCertStore::empty();
    roots.add(server_identity.cert.der().clone()).expect("add server trust anchor");
    let config = ClientConfig::builder_with_provider(hybrid_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client profile")
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![
                future_identity.cert.der().clone(),
                ca_certificate.der().clone(),
            ],
            key(&future_identity),
        ).expect("configure not-yet-valid client chain");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(config), server_name)
        .expect("create TLS client with future identity");
    let mut stream = TcpStream::connect(address).expect("connect to TLS acceptor");
    let client_result = complete_client(&mut client, &mut stream);
    drop(stream);
    let server_result = server.join().expect("join server");
    assert!(client_result.is_err() || server_result.is_err(),
        "mandatory mTLS must reject a not-yet-valid client certificate");
    assert!(server_result.is_err(),
        "server must not expose workload identity from a not-yet-valid certificate");
}

#[test]
fn real_hybrid_mtls_handshake_rejects_leaf_from_untrusted_issuer() {
    fn make_ca() -> (rcgen::KeyPair, rcgen::Certificate) {
        let key = rcgen::KeyPair::generate().expect("generate lab CA key");
        let mut params = rcgen::CertificateParams::new(Vec::new())
            .expect("create lab CA parameters");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let certificate = params.self_signed(&key).expect("self-sign lab CA");
        (key, certificate)
    }

    let (trusted_ca_key, trusted_ca) = make_ca();
    let (untrusted_ca_key, untrusted_ca) = make_ca();
    let leaf_key = rcgen::KeyPair::generate().expect("generate workload leaf key");
    let leaf_params = rcgen::CertificateParams::new(vec![
        "payments.prod.workloads.example".to_owned(),
    ]).expect("create workload leaf parameters");
    let leaf_certificate = leaf_params.signed_by(
        &leaf_key,
        &untrusted_ca,
        &untrusted_ca_key,
    ).expect("sign leaf with untrusted issuer");
    let leaf_identity = rcgen::CertifiedKey {
        cert: leaf_certificate,
        key_pair: leaf_key,
    };
    let server_identity = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
    ]).expect("generate server certificate");

    let acceptor = acceptor(trusted_ca.der().clone(), &server_identity);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("listener address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut connection = acceptor.accept().expect("create acceptor-owned connection");
        while connection.is_handshaking() {
            if let Err(error) = connection.complete_io(&mut stream) {
                return Err(error);
            }
        }
        connection.peer_identity().map_err(|_| {
            io::Error::new(io::ErrorKind::PermissionDenied, "untrusted client issuer")
        })
    });

    let mut roots = RootCertStore::empty();
    roots.add(server_identity.cert.der().clone()).expect("add server trust anchor");
    let config = ClientConfig::builder_with_provider(hybrid_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client profile")
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![
                leaf_identity.cert.der().clone(),
                untrusted_ca.der().clone(),
            ],
            key(&leaf_identity),
        ).expect("configure client chain from untrusted issuer");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(config), server_name)
        .expect("create TLS client with untrusted issuer");
    let mut stream = TcpStream::connect(address).expect("connect to TLS acceptor");
    let client_result = complete_client(&mut client, &mut stream);
    drop(stream);
    let server_result = server.join().expect("join server");
    assert!(client_result.is_err() || server_result.is_err(),
        "mandatory mTLS must reject a leaf signed by an untrusted issuer");
    assert!(server_result.is_err(),
        "server must not expose workload identity from an untrusted issuer");
    let _ = trusted_ca_key;
}
