//! Isolated TLS 1.3 hybrid-key-exchange integration smoke test.
//!
//! This experiment is not part of the AEGIS-PQ workspace and is not production
//! TLS support. It tests one Rustls/AWS-LC client-server handshake through a
//! byte-forwarding TCP proxy. The proxy does not terminate TLS.

pub mod authenticated_workload_connection;
pub mod postgres_agent_repository;
pub mod postgres_orchestration_repository;
pub mod postgres_execution_repository;
pub mod postgres_verifier_profile_repository;
pub mod postgres_verifier_profile_lifecycle;
pub mod postgres_workload_lifecycle;
pub mod provider_reconciliation;
pub mod stripe_payment_intents;
pub mod tool_execution;
pub mod workload_identity_repository;
pub mod read_only_evidence_worker;
pub mod confined_evidence_reader;
pub mod postgres_read_authorization;
pub mod postgres_evidence_results;
pub mod evidence_envelope_encryption;
pub mod openbao_transit_kms;
pub mod postgres_openbao_key_resolver;
pub mod openbao_workload_auth;
pub mod openbao_workload_transit_session;

#[cfg(test)]
mod verifier_authenticated_trust_domain_tests;

#[cfg(test)]
mod tests {
    use std::{
        env, fs,
        io::{self, Read, Write},
        net::{TcpListener, TcpStream},
        process::{Command, Stdio},
        sync::{Arc, Mutex},
        thread,
    };

    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };

    fn hybrid_provider() -> Arc<rustls::crypto::CryptoProvider> {
        let mut provider = aws_lc_rs::default_provider();
        // Fail closed for this experiment: do not permit a classical fallback.
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
        Arc::new(provider)
    }

    fn proxy(listener: TcpListener, upstream: std::net::SocketAddr) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let (mut downstream, _) = listener.accept().expect("proxy accept");
            let mut upstream = TcpStream::connect(upstream).expect("proxy upstream connect");
            let mut downstream_reader = downstream.try_clone().expect("clone downstream");
            let mut upstream_reader = upstream.try_clone().expect("clone upstream");

            // The test closes the client immediately after the handshake. A
            // peer may therefore reset either half of the proxy connection;
            // treat that as normal teardown, but surface all other I/O errors.
            let forward = thread::spawn(move || {
                match io::copy(&mut downstream_reader, &mut upstream) {
                    Ok(_) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                        ) => {}
                    Err(error) => panic!("forward client bytes: {error}"),
                }
            });
            match io::copy(&mut upstream_reader, &mut downstream) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                    ) => {}
                Err(error) => panic!("forward server bytes: {error}"),
            }
            forward.join().expect("join client-to-server forwarder");
        })
    }

    fn finish_client_handshake(connection: &mut ClientConnection, stream: &mut TcpStream) {
        while connection.is_handshaking() {
            connection.complete_io(stream).expect("client TLS handshake");
        }
    }

    fn finish_server_handshake<S: Read + Write>(connection: &mut ServerConnection, stream: &mut S) {
        while connection.is_handshaking() {
            connection.complete_io(stream).expect("server TLS handshake");
        }
    }


    struct RecordingStream {
        stream: TcpStream,
        read_bytes: Arc<Mutex<Vec<u8>>>,
        written_bytes: Arc<Mutex<Vec<u8>>>,
    }

    impl Read for RecordingStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = self.stream.read(buffer)?;
            self.read_bytes.lock().expect("read capture lock").extend_from_slice(&buffer[..count]);
            Ok(count)
        }
    }

    impl Write for RecordingStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            let count = self.stream.write(buffer)?;
            self.written_bytes.lock().expect("write capture lock").extend_from_slice(&buffer[..count]);
            Ok(count)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }

    fn handshake_bytes(records: &[u8]) -> Vec<u8> {
        let mut offset = 0;
        let mut handshake = Vec::new();
        while offset + 5 <= records.len() {
            let content_type = records[offset];
            let record_len = u16::from_be_bytes([records[offset + 3], records[offset + 4]]) as usize;
            offset += 5;
            if offset + record_len > records.len() {
                break;
            }
            if content_type == 22 {
                handshake.extend_from_slice(&records[offset..offset + record_len]);
            }
            offset += record_len;
        }
        handshake
    }

    fn extension_value<'a>(body: &'a [u8], wanted: u16) -> &'a [u8] {
        let mut pos = 2 + 32;
        let session_id_len = body[pos] as usize;
        pos += 1 + session_id_len;
        let cipher_suites_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2 + cipher_suites_len;
        let compression_len = body[pos] as usize;
        pos += 1 + compression_len;
        let extensions_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let end = pos + extensions_len;
        while pos + 4 <= end {
            let kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            assert!(pos + len <= end, "truncated TLS extension");
            if kind == wanted {
                return &body[pos..pos + len];
            }
            pos += len;
        }
        panic!("TLS extension {wanted:#06x} not found");
    }


    fn server_extension_value<'a>(body: &'a [u8], wanted: u16) -> &'a [u8] {
        let mut pos = 2 + 32;
        let session_id_len = body[pos] as usize;
        pos += 1 + session_id_len;
        pos += 2; // selected cipher suite
        pos += 1; // legacy compression method
        let extensions_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let end = pos + extensions_len;
        while pos + 4 <= end {
            let kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            assert!(pos + len <= end, "truncated ServerHello extension");
            if kind == wanted {
                return &body[pos..pos + len];
            }
            pos += len;
        }
        panic!("ServerHello extension {wanted:#06x} not found");
    }

    fn parse_first_handshake(records: &[u8], expected_type: u8) -> Vec<u8> {
        let bytes = handshake_bytes(records);
        assert!(bytes.len() >= 4, "missing TLS handshake message");
        assert_eq!(bytes[0], expected_type, "unexpected first handshake message");
        let len = ((bytes[1] as usize) << 16) | ((bytes[2] as usize) << 8) | bytes[3] as usize;
        assert!(bytes.len() >= len + 4, "truncated TLS handshake message");
        bytes[4..4 + len].to_vec()
    }

    fn assert_client_key_share(records: &[u8]) {
        let hello = parse_first_handshake(records, 1);
        let ext = extension_value(&hello, 0x0033);
        let shares_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
        assert_eq!(shares_len, ext.len() - 2, "invalid client key_share vector length");
        let mut pos = 2;
        let mut found = false;
        while pos + 4 <= ext.len() {
            let group = u16::from_be_bytes([ext[pos], ext[pos + 1]]);
            let share_len = u16::from_be_bytes([ext[pos + 2], ext[pos + 3]]) as usize;
            pos += 4;
            assert!(pos + share_len <= ext.len(), "truncated client key share");
            if group == 0x11EC {
                assert!(!found, "duplicate X25519MLKEM768 client key share");
                assert_eq!(share_len, 1216, "RFC 10024 client key share must be 1216 bytes");

                // RFC 10024 encodes the client share as the 1,184-byte
                // ML-KEM-768 encapsulation key followed by a 32-byte X25519
                // ephemeral public share. Check the actual split, not only
                // the concatenated length. The ML-KEM bytes remain opaque here:
                // this parser does not validate their polynomial encoding.
                let mlkem_encapsulation_key = &ext[pos..pos + 1184];
                let x25519_ephemeral_share = &ext[pos + 1184..pos + 1216];
                assert_eq!(mlkem_encapsulation_key.len(), 1184);
                assert_eq!(x25519_ephemeral_share.len(), 32);

                found = true;
            }
            pos += share_len;
        }
        assert_eq!(pos, ext.len(), "trailing bytes in client key_share");
        assert!(found, "X25519MLKEM768 (0x11EC) absent from ClientHello key_share");
    }

    fn assert_server_key_share(records: &[u8]) {
        let hello = parse_first_handshake(records, 2);
        let ext = server_extension_value(&hello, 0x0033);
        assert!(ext.len() >= 4, "truncated ServerHello key_share");
        let group = u16::from_be_bytes([ext[0], ext[1]]);
        let share_len = u16::from_be_bytes([ext[2], ext[3]]) as usize;
        assert_eq!(group, 0x11EC, "ServerHello selected unexpected group");
        assert_eq!(share_len, 1120, "RFC 10024 server key share must be 1120 bytes");
        assert_eq!(ext.len(), 4 + share_len, "invalid ServerHello key_share length");

        // RFC 10024 encodes the server share as the 1,088-byte ML-KEM-768
        // ciphertext followed by a 32-byte X25519 ephemeral public share.
        // The ciphertext is checked as an opaque, correctly bounded component;
        // this does not independently validate its cryptographic contents.
        let server_share = &ext[4..];
        let mlkem_ciphertext = &server_share[..1088];
        let x25519_ephemeral_share = &server_share[1088..1120];
        assert_eq!(mlkem_ciphertext.len(), 1088);
        assert_eq!(x25519_ephemeral_share.len(), 32);

    }

    #[test]
    fn tls13_hybrid_handshake_succeeds_through_configured_passthrough_gateway() {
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

        // Bind a fixed destination address when the HAProxy CI job requests it.
        let backend_bind = env::var("AEGIS_HAPROXY_BACKEND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:0".to_owned());
        let server_listener = TcpListener::bind(&backend_bind).expect("bind TLS server");
        let server_address = server_listener.local_addr().expect("server address");
        let server = thread::spawn(move || {
            let (mut stream, _) = server_listener.accept().expect("TLS server accept");
            let mut connection = ServerConnection::new(Arc::new(server_config))
                .expect("create TLS server connection");
            finish_server_handshake(&mut connection, &mut stream);
            format!(
                "{:?}",
                connection
                    .negotiated_key_exchange_group()
                    .expect("server negotiated key exchange")
                    .name()
            )
        });

        // In HAProxy mode, the client connects only to the intermediary.
        let haproxy_frontend = env::var("AEGIS_HAPROXY_FRONTEND_ADDR").ok();
        let (client_address, proxy_handle) = if let Some(address) = haproxy_frontend {
            (address.parse().expect("valid HAProxy frontend address"), None)
        } else {
            let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind opaque proxy");
            let proxy_address = proxy_listener.local_addr().expect("proxy address");
            (proxy_address, Some(proxy(proxy_listener, server_address)))
        };

        let mut client_stream = TcpStream::connect(client_address)
            .expect("connect to configured TLS pass-through intermediary");
        let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
        let mut client_connection = ClientConnection::new(Arc::new(client_config), server_name)
            .expect("create TLS client connection");
        finish_client_handshake(&mut client_connection, &mut client_stream);

        let client_group = format!(
            "{:?}",
            client_connection
                .negotiated_key_exchange_group()
                .expect("client negotiated key exchange")
                .name()
        );
        let server_group = server.join().expect("join TLS server");
        drop(client_stream);
        if let Some(proxy) = proxy_handle {
            proxy.join().expect("join opaque proxy");
        }

        assert_eq!(client_group, "X25519MLKEM768");
        assert_eq!(server_group, "X25519MLKEM768");
    }

    #[test]
    fn openssl_client_interoperates_with_rustls_hybrid_server() {
        let openssl = env::var("OPENSSL_BIN").unwrap_or_else(|_| "openssl".to_owned());
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate test certificate");
        let certificate: CertificateDer<'static> = certified.cert.der().clone();

        let stem = format!("aegis-pq-openssl-interop-{}", std::process::id());
        let cert_path = env::temp_dir().join(format!("{stem}.pem"));
        let key_path = env::temp_dir().join(format!("{stem}-key.pem"));
        fs::write(&cert_path, certified.cert.pem()).expect("write test certificate PEM");
        fs::write(&key_path, certified.key_pair.serialize_pem())
            .expect("write test private key PEM");

        let provider = hybrid_provider();
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 server versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    certified.key_pair.serialize_der(),
                )),
            )
            .expect("configure test server certificate");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind Rustls server");
        let address = listener.local_addr().expect("Rustls server address");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("Rustls server accept");
            let read_bytes = Arc::new(Mutex::new(Vec::new()));
            let written_bytes = Arc::new(Mutex::new(Vec::new()));
            let mut recording = RecordingStream {
                stream,
                read_bytes: Arc::clone(&read_bytes),
                written_bytes: Arc::clone(&written_bytes),
            };
            let mut connection = ServerConnection::new(Arc::new(server_config))
                .expect("create Rustls server connection");
            finish_server_handshake(&mut connection, &mut recording);
            // OpenSSL s_client treats an abrupt TCP close as an error even after a
            // successful TLS 1.3 handshake. Send the protocol-level close_notify
            // so this interoperability test also has a clean TLS shutdown.
            connection.send_close_notify();
            while connection.wants_write() {
                connection
                    .write_tls(&mut recording)
                    .expect("write TLS close_notify to OpenSSL client");
            }
            (
                format!(
                    "{:?}",
                    connection
                        .negotiated_key_exchange_group()
                        .expect("Rustls server negotiated key exchange")
                        .name()
                ),
                read_bytes.lock().expect("read capture lock").clone(),
                written_bytes.lock().expect("write capture lock").clone(),
            )
        });

        let output = Command::new(&openssl)
            .args([
                "s_client",
                "-connect",
                &address.to_string(),
                "-servername",
                "localhost",
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
                "-brief",
                "-CAfile",
                cert_path.to_str().expect("certificate path UTF-8"),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run OpenSSL s_client; install OpenSSL 3.5.9 or set OPENSSL_BIN");

        let (server_group, client_wire, server_wire) = server.join().expect("join Rustls server");
        assert_client_key_share(&client_wire);
        assert_server_key_share(&server_wire);
        let transcript = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let _ = fs::remove_file(&cert_path);
        let _ = fs::remove_file(&key_path);

        assert!(
            output.status.success(),
            "OpenSSL s_client failed (status {:?}):\n{transcript}",
            output.status.code()
        );
        assert!(
            transcript.contains("Negotiated TLS1.3 group: X25519MLKEM768"),
            "OpenSSL did not report the required negotiated hybrid group:\n{transcript}"
        );
        assert_eq!(server_group, "X25519MLKEM768");
    }

}


// Test-only application-layer authorization/idempotency contract model.
#[cfg(test)]
mod app_security;

// Test-only DER-level X.509 SAN parsing boundary; does not validate TLS peers.
#[cfg(test)]
mod certificate_identity;


// Test-only agent registry and tool authorization contract.
#[cfg(test)]
mod agent_registry;

// Real-handshake acceptance tests for the experimental mandatory-mTLS boundary.
#[cfg(test)]
mod real_mtls_acceptance_tests;
