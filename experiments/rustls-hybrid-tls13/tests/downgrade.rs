//! Negative TLS negotiation tests for the isolated hybrid TLS harness.
//!
//! These tests verify fail-closed behavior when the peer cannot negotiate
//! TLS 1.3 or the required X25519MLKEM768 group. They do not claim that every
//! deployment intermediary preserves these policies.

use std::{
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
};

use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};

fn provider_with_group(group: &'static dyn rustls::crypto::SupportedKxGroup) -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![group];
    Arc::new(provider)
}

fn run_rejected_negotiation(
    client_group: &'static dyn rustls::crypto::SupportedKxGroup,
    client_versions: &[&'static rustls::SupportedProtocolVersion],
) {
    let server_identity =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate test server identity");
    let server_certificate: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));

    let mut roots = RootCertStore::empty();
    roots
        .add(server_certificate.clone())
        .expect("trust test server certificate");

    let server_provider = provider_with_group(aws_lc_rs::kx_group::X25519MLKEM768);
    let client_provider = provider_with_group(client_group);

    let server_config = ServerConfig::builder_with_provider(server_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3-only server")
        .with_no_client_auth()
        .with_single_cert(vec![server_certificate], server_private_key)
        .expect("configure server certificate");

    let client_config = ClientConfig::builder_with_provider(client_provider)
        .with_protocol_versions(client_versions)
        .expect("configure client protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind negotiation server");
    let address = listener.local_addr().expect("server address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut connection =
            ServerConnection::new(Arc::new(server_config)).expect("create TLS server");
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                return false;
            }
        }
        true
    });

    let mut stream = TcpStream::connect(address).expect("connect client");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut connection = ClientConnection::new(Arc::new(client_config), server_name)
        .expect("create TLS client");
    while connection.is_handshaking() {
        if connection.complete_io(&mut stream).is_err() {
            break;
        }
    }
    let client_completed = !connection.is_handshaking();
    drop(stream);
    let server_completed = server.join().expect("join negotiation server");

    assert!(
        !client_completed && !server_completed,
        "negotiation unexpectedly succeeded (client completed: {client_completed}, server completed: {server_completed})"
    );
}

#[test]
fn tls13_hybrid_server_rejects_classical_only_client_without_fallback() {
    run_rejected_negotiation(
        aws_lc_rs::kx_group::X25519,
        &[&rustls::version::TLS13],
    );
}

#[test]
fn tls13_only_server_rejects_tls12_only_client() {
    run_rejected_negotiation(
        aws_lc_rs::kx_group::X25519MLKEM768,
        &[&rustls::version::TLS12],
    );
}
