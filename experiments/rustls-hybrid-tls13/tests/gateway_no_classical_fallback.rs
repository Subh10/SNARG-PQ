//! Strict-profile downgrade rejection through the opaque HAProxy frontend.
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
fn classical_only_peer_is_rejected_without_hybrid_fallback_through_haproxy() {
    // Prefer the current SNARG-PQ names; retain the former names for older CI callers.
    let backend = env::var("SNARG_HAPROXY_BACKEND_ADDR")
        .or_else(|_| env::var("AEGIS_HAPROXY_BACKEND_ADDR"))
        .expect("CI must provide the HAProxy destination bind address");
    let frontend = env::var("SNARG_HAPROXY_FRONTEND_ADDR")
        .or_else(|_| env::var("AEGIS_HAPROXY_FRONTEND_ADDR"))
        .expect("CI must provide the HAProxy frontend address");
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate test certificate");
    let certificate: CertificateDer<'static> = certified.cert.der().clone();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).expect("trust test certificate");

    // Destination is strict: only the hybrid group is enabled.
    let server_config = ServerConfig::builder_with_provider(hybrid_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server versions")
        .with_no_client_auth()
        .with_single_cert(vec![certificate], private_key)
        .expect("configure test server certificate");
    let listener = TcpListener::bind(backend).expect("bind TLS destination");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("destination accept");
        let mut connection = ServerConnection::new(Arc::new(server_config))
            .expect("create destination TLS connection");
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                break;
            }
        }
        assert!(connection.negotiated_key_exchange_group().is_none(),
            "strict hybrid destination unexpectedly negotiated a key exchange");
    });

    // Deliberately classical-only client simulates a peer attempting fallback.
    let mut classical = aws_lc_rs::default_provider();
    classical.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    let client_config = ClientConfig::builder_with_provider(Arc::new(classical))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut stream = TcpStream::connect(frontend).expect("connect to HAProxy frontend");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(client_config), server_name)
        .expect("create classical-only client");
    let mut rejected = false;
    while client.is_handshaking() {
        if client.complete_io(&mut stream).is_err() {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "classical-only peer was not rejected by strict hybrid endpoint");
    server.join().expect("join destination server");
}
