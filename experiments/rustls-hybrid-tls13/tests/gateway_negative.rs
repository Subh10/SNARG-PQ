//! Negative TLS identity test through the configured opaque HAProxy frontend.
//! This is an isolated experiment, not production PKI validation.

use std::{env, net::{TcpListener, TcpStream}, sync::Arc, thread};

use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};

fn hybrid_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

#[test]
fn rejects_wrong_destination_name_through_haproxy_passthrough() {
    // Prefer current SNARG-PQ names; retain legacy names for older CI callers.
    let backend = env::var("SNARG_HAPROXY_BACKEND_ADDR")
        .or_else(|_| env::var("AEGIS_HAPROXY_BACKEND_ADDR"))
        .expect("CI must provide the HAProxy destination bind address");
    let frontend = env::var("SNARG_HAPROXY_FRONTEND_ADDR")
        .or_else(|_| env::var("AEGIS_HAPROXY_FRONTEND_ADDR"))
        .expect("CI must provide the HAProxy frontend address");

    // The certificate is trusted but is valid only for localhost. The client
    // deliberately requests wrong.example to isolate service-name validation.
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate test certificate");
    let certificate: CertificateDer<'static> = certified.cert.der().clone();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).expect("trust test certificate");

    let provider = hybrid_provider();
    let client_config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server versions")
        .with_no_client_auth()
        .with_single_cert(vec![certificate], private_key)
        .expect("configure test server certificate");

    let listener = TcpListener::bind(&backend).expect("bind TLS destination");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("destination accept");
        let mut connection = ServerConnection::new(Arc::new(server_config))
            .expect("create destination TLS connection");
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                break; // Expected: client rejects the certificate identity.
            }
        }
    });

    let mut stream = TcpStream::connect(frontend).expect("connect to HAProxy frontend");
    let wrong_name = ServerName::try_from("wrong.example".to_owned())
        .expect("valid test server name");
    let mut client = ClientConnection::new(Arc::new(client_config), wrong_name)
        .expect("create TLS client connection");
    let mut rejected = false;
    while client.is_handshaking() {
        if client.complete_io(&mut stream).is_err() {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "client unexpectedly accepted a trusted certificate with the wrong SAN");
    server.join().expect("join destination server");
}
