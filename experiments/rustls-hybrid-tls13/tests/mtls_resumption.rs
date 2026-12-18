//! mTLS session-resumption acceptance test for the isolated Rustls harness.
//!
//! The test verifies that the resumed session remains associated with the
//! authenticated client identity and that the resumed handshake negotiates a
//! key-exchange group (PSK-DHE), rather than accepting PSK-only resumption.
//! Ephemeral self-signed test certificates are not a production PKI profile.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
};

use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, RootCertStore, ServerConfig,
    ServerConnection, crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
};

fn hybrid_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

fn finish_client(connection: &mut ClientConnection, stream: &mut TcpStream) {
    while connection.is_handshaking() {
        connection.complete_io(stream).expect("client TLS handshake");
    }
}

fn finish_server(connection: &mut ServerConnection, stream: &mut TcpStream) {
    while connection.is_handshaking() {
        connection.complete_io(stream).expect("server TLS handshake");
    }
}

fn read_marker(connection: &mut ClientConnection, stream: &mut TcpStream) {
    let mut byte = [0u8; 1];
    loop {
        match connection.reader().read(&mut byte) {
            Ok(1) => {
                assert_eq!(byte[0], b'R');
                return;
            }
            Ok(_) => panic!("server closed before sending marker"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                connection.complete_io(stream).expect("read marker and ticket");
            }
            Err(error) => panic!("read server marker: {error}"),
        }
    }
}

#[test]
fn tls13_hybrid_mtls_resumption_preserves_peer_identity_and_uses_psk_dhe() {
    let server_identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate test server identity");
    let server_certificate: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));

    let client_identity = rcgen::generate_simple_self_signed(vec!["aegis-client.prod.workloads.example".to_owned()])
        .expect("generate test client identity");
    let client_certificate: CertificateDer<'static> = client_identity.cert.der().clone();
    let client_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_identity.key_pair.serialize_der(),
    ));

    let mut server_roots = RootCertStore::empty();
    server_roots.add(server_certificate.clone()).expect("trust server test certificate");
    let mut client_roots = RootCertStore::empty();
    client_roots.add(client_certificate.clone()).expect("trust client test certificate");

    let provider = hybrid_provider();
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client versions")
            .with_root_certificates(server_roots)
            .with_client_auth_cert(vec![client_certificate], client_private_key)
            .expect("configure client certificate"),
    );
    let client_verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        provider.clone(),
    )
    .build()
    .expect("build mandatory client certificate verifier");
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 server versions")
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![server_certificate], server_private_key)
            .expect("configure server certificate"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mTLS resumption server");
    let address = listener.local_addr().expect("server address");
    let server_config_for_thread = Arc::clone(&server_config);
    let server = thread::spawn(move || {
        let mut outcomes = Vec::new();
        for expected_kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let (mut stream, _) = listener.accept().expect("accept mTLS client");
            let mut connection = ServerConnection::new(Arc::clone(&server_config_for_thread))
                .expect("create TLS server connection");
            finish_server(&mut connection, &mut stream);

            assert_eq!(connection.handshake_kind(), Some(expected_kind));
            let client_chain = connection.peer_certificates().expect(
                "server must retain authenticated client certificate identity on full and resumed handshakes",
            );
            assert!(!client_chain.is_empty(), "client certificate chain must not be empty");

            let group = connection
                .negotiated_key_exchange_group()
                .expect("full and resumed handshakes must negotiate a key-exchange group")
                .name();

            connection.writer().write_all(b"R").expect("write server marker");
            connection.complete_io(&mut stream).expect("flush marker and session ticket");
            outcomes.push((expected_kind, group));
        }
        outcomes
    });

    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    for expected_kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let mut stream = TcpStream::connect(address).expect("connect mTLS client");
        let mut connection = ClientConnection::new(Arc::clone(&client_config), server_name.clone())
            .expect("create TLS client");
        finish_client(&mut connection, &mut stream);

        assert_eq!(connection.handshake_kind(), Some(expected_kind));
        let server_chain = connection.peer_certificates().expect("server certificate chain");
        assert!(!server_chain.is_empty(), "server certificate chain must not be empty");

        let group = connection
            .negotiated_key_exchange_group()
            .expect("full and resumed handshakes must negotiate a key-exchange group");
        assert_eq!(group.name(), rustls::NamedGroup::X25519MLKEM768);

        read_marker(&mut connection, &mut stream);
        drop(connection);
        drop(stream);
    }

    let outcomes = server.join().expect("join mTLS resumption server");
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].0, HandshakeKind::Full);
    assert_eq!(outcomes[1].0, HandshakeKind::Resumed);
    assert_eq!(outcomes[0].1, rustls::NamedGroup::X25519MLKEM768);
    assert_eq!(outcomes[1].1, rustls::NamedGroup::X25519MLKEM768);
}
