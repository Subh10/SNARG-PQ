//! Negative server-certificate validity test for the isolated TLS 1.3 harness.
//!
//! A trusted but expired server certificate must not be accepted by a client.
//! This is a WebPKI validation smoke test, not a production PKI profile.

use std::{
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
};

use rcgen::{CertificateParams, KeyPair, date_time_ymd};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};

#[test]
fn tls13_hybrid_client_rejects_trusted_expired_server_certificate() {
    let server_key = KeyPair::generate().expect("generate expired server key");
    let mut server_params = CertificateParams::new(vec!["localhost".to_owned()])
        .expect("create expired server certificate parameters");
    server_params.not_before = date_time_ymd(2020, 1, 1);
    server_params.not_after = date_time_ymd(2020, 1, 2);
    let server_identity = server_params
        .self_signed(&server_key)
        .expect("self-sign expired server certificate");
    let server_certificate: CertificateDer<'static> = server_identity.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_key.serialize_der(),
    ));

    let mut roots = RootCertStore::empty();
    roots
        .add(server_certificate.clone())
        .expect("trust expired server certificate");

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let provider = Arc::new(provider);

    let client_config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server versions")
        .with_no_client_auth()
        .with_single_cert(vec![server_certificate], server_private_key)
        .expect("configure expired server certificate");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind expired-cert server");
    let address = listener.local_addr().expect("expired-cert server address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept expired-cert client");
        let mut connection =
            ServerConnection::new(Arc::new(server_config)).expect("create TLS server");
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                return false;
            }
        }
        true
    });

    let mut stream = TcpStream::connect(address).expect("connect expired-cert client");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut connection =
        ClientConnection::new(Arc::new(client_config), server_name).expect("create TLS client");
    let mut rejected = false;
    while connection.is_handshaking() {
        if connection.complete_io(&mut stream).is_err() {
            rejected = true;
            break;
        }
    }
    drop(stream);

    assert!(rejected, "client accepted a trusted but expired server certificate");
    assert!(
        !server.join().expect("join expired-cert server"),
        "server unexpectedly completed the handshake after client rejection"
    );
}
