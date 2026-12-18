//! TLS 1.3 session-resumption smoke test for the isolated hybrid harness.
//!
//! 0-RTT is intentionally not enabled or exercised. The test requires the
//! second connection to be reported by Rustls as a resumed handshake.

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

fn exchange_one_byte(
    connection: &mut ClientConnection,
    stream: &mut TcpStream,
) {
    let mut byte = [0u8; 1];
    loop {
        match connection.reader().read(&mut byte) {
            Ok(1) => {
                assert_eq!(byte[0], b'R');
                return;
            }
            Ok(_) => panic!("server closed before sending application data"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                connection.complete_io(stream).expect("read server application data and ticket");
            }
            Err(error) => panic!("read server application data: {error}"),
        }
    }
}

#[test]
fn tls13_hybrid_session_resumption_is_resumed_and_0rtt_is_not_used() {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate test server identity");
    let certificate: CertificateDer<'static> = identity.cert.der().clone();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        identity.key_pair.serialize_der(),
    ));

    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).expect("trust test server certificate");

    let provider = hybrid_provider();
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 server versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .expect("configure test server certificate"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind session server");
    let address = listener.local_addr().expect("session server address");
    let server_config_for_thread = Arc::clone(&server_config);
    let server = thread::spawn(move || {
        let mut observed = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept session client");
            let mut connection = ServerConnection::new(Arc::clone(&server_config_for_thread))
                .expect("create TLS server connection");
            finish_server(&mut connection, &mut stream);
            observed.push(connection.handshake_kind());
            connection.writer().write_all(b"R").expect("write server marker");
            connection.complete_io(&mut stream).expect("flush server marker and tickets");
        }
        observed
    });

    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");

    let mut first_stream = TcpStream::connect(address).expect("connect first session");
    let mut first = ClientConnection::new(Arc::clone(&client_config), server_name.clone())
        .expect("create first TLS client");
    finish_client(&mut first, &mut first_stream);
    assert_eq!(first.handshake_kind(), Some(HandshakeKind::Full));
    exchange_one_byte(&mut first, &mut first_stream);
    drop(first_stream);
    drop(first);

    let mut second_stream = TcpStream::connect(address).expect("connect resumed session");
    let mut second = ClientConnection::new(Arc::clone(&client_config), server_name)
        .expect("create second TLS client");
    finish_client(&mut second, &mut second_stream);
    assert_eq!(
        second.handshake_kind(),
        Some(HandshakeKind::Resumed),
        "second connection must use a TLS 1.3 PSK resumption handshake"
    );
    exchange_one_byte(&mut second, &mut second_stream);
    drop(second_stream);

    let server_handshakes = server.join().expect("join session server");
    assert_eq!(server_handshakes.len(), 2);
    assert_eq!(server_handshakes[0], Some(HandshakeKind::Full));
    assert_eq!(server_handshakes[1], Some(HandshakeKind::Resumed));
}
