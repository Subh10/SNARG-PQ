//! HAProxy failure behavior when its configured TLS destination is unavailable.
use std::{env, net::TcpStream, sync::Arc, time::Duration};
use rustls::{ClientConfig, ClientConnection, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName};

#[test]
fn unavailable_backend_fails_closed_through_haproxy() {
    // Prefer the current SNARG-PQ name; retain the legacy name for older CI callers.
    let frontend = env::var("SNARG_HAPROXY_FRONTEND_ADDR")
        .or_else(|_| env::var("AEGIS_HAPROXY_FRONTEND_ADDR"))
        .expect("CI must provide the HAProxy frontend address");
    // CI runs this as a separate process after the wrong-SAN test has exited,
    // so the destination listener is closed while HAProxy remains available.
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let client_config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let mut stream = TcpStream::connect(frontend)
        .expect("HAProxy frontend should remain reachable without backend");
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("set read timeout");
    stream.set_write_timeout(Some(Duration::from_secs(5))).expect("set write timeout");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut client = ClientConnection::new(Arc::new(client_config), server_name)
        .expect("create TLS client connection");
    let mut rejected = false;
    while client.is_handshaking() {
        if client.complete_io(&mut stream).is_err() {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "TLS handshake unexpectedly succeeded with no destination backend");
}
