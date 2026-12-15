//! RFC 9266 tls-exporter channel-binding checks for the isolated Rustls harness.
//!
//! The exported value is channel-binding data, not a secret and not an
//! application key. It must never be used directly as a MAC or encryption key.

use std::{
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
};

use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
};

const RFC_9266_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
const EXPORTER_LEN: usize = 32;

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

fn export_channel_binding(
    connection: &impl ExporterConnection,
) -> [u8; EXPORTER_LEN] {
    connection.exporter()
}

trait ExporterConnection {
    fn exporter(&self) -> [u8; EXPORTER_LEN];
}

impl ExporterConnection for ClientConnection {
    fn exporter(&self) -> [u8; EXPORTER_LEN] {
        self.export_keying_material(
            [0u8; EXPORTER_LEN],
            RFC_9266_LABEL,
            None, // RFC 9266 specifies an empty context.
        )
        .expect("derive RFC 9266 tls-exporter channel binding")
    }
}

impl ExporterConnection for ServerConnection {
    fn exporter(&self) -> [u8; EXPORTER_LEN] {
        self.export_keying_material(
            [0u8; EXPORTER_LEN],
            RFC_9266_LABEL,
            None, // RFC 9266 specifies an empty context.
        )
        .expect("derive RFC 9266 tls-exporter channel binding")
    }
}

#[test]
fn rfc9266_exporter_matches_on_each_authenticated_hybrid_mtls_channel_and_is_unique() {
    let server_identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate test server identity");
    let server_certificate: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));

    let client_identity =
        rcgen::generate_simple_self_signed(vec!["aegis-client.prod.workloads.example".to_owned()])
            .expect("generate test client identity");
    let client_certificate: CertificateDer<'static> = client_identity.cert.der().clone();
    let client_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_identity.key_pair.serialize_der(),
    ));

    let mut server_roots = RootCertStore::empty();
    server_roots
        .add(server_certificate.clone())
        .expect("trust server test certificate");
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(client_certificate.clone())
        .expect("trust client test certificate");

    let provider = hybrid_provider();
    let server_verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        provider.clone(),
    )
    .build()
    .expect("build mandatory client certificate verifier");
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 server versions")
            .with_client_cert_verifier(server_verifier)
            .with_single_cert(vec![server_certificate], server_private_key)
            .expect("configure server certificate"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind channel-binding server");
    let address = listener.local_addr().expect("server address");
    let server_config_for_thread = Arc::clone(&server_config);
    let server = thread::spawn(move || {
        let mut bindings = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept mTLS client");
            let mut connection =
                ServerConnection::new(Arc::clone(&server_config_for_thread))
                    .expect("create TLS server connection");
            finish_server(&mut connection, &mut stream);
            assert!(
                connection.peer_certificates().is_some_and(|chain| !chain.is_empty()),
                "server must authenticate the client certificate before exporting channel binding"
            );
            assert_eq!(
                connection.negotiated_key_exchange_group().map(|group| group.name()),
                Some(rustls::NamedGroup::X25519MLKEM768),
                "channel must use the required hybrid key exchange"
            );
            bindings.push(export_channel_binding(&connection));
        }
        bindings
    });

    let mut client_bindings = Vec::new();
    for _ in 0..2 {
        // A fresh client config per connection prevents resumption from
        // obscuring the distinct-full-channel uniqueness assertion.
        let client_config = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3 client versions")
                .with_root_certificates(server_roots.clone())
                .with_client_auth_cert(
                    vec![client_certificate.clone()],
                    client_private_key.clone_key(),
                )
                .expect("configure client certificate"),
        );
        let mut stream = TcpStream::connect(address).expect("connect mTLS client");
        let server_name =
            ServerName::try_from("localhost".to_owned()).expect("server name");
        let mut connection =
            ClientConnection::new(client_config, server_name).expect("create TLS client");
        finish_client(&mut connection, &mut stream);
        assert!(
            connection.peer_certificates().is_some_and(|chain| !chain.is_empty()),
            "client must authenticate the server certificate before exporting channel binding"
        );
        assert_eq!(
            connection.negotiated_key_exchange_group().map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "channel must use the required hybrid key exchange"
        );
        client_bindings.push(export_channel_binding(&connection));
    }

    let server_bindings = server.join().expect("join channel-binding server");
    assert_eq!(server_bindings.len(), 2);
    assert_eq!(client_bindings.len(), 2);

    // The two peers on one connection must compute exactly the same binding.
    assert_eq!(client_bindings[0], server_bindings[0]);
    assert_eq!(client_bindings[1], server_bindings[1]);

    // Independent full handshakes must not share a channel-binding value.
    assert_ne!(client_bindings[0], client_bindings[1]);
    assert_ne!(server_bindings[0], server_bindings[1]);
}
