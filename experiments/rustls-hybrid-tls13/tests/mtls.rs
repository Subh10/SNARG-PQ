//! Focused mutual-TLS test for the isolated RFC 10024 TLS harness.
//!
//! This checks that TLS 1.3 client-certificate authentication can coexist
//! with the explicitly selected X25519MLKEM768 key exchange. Test identities
//! are ephemeral self-signed certificates; this is not a production PKI profile.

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

#[test]
fn tls13_hybrid_handshake_authenticates_both_peers_with_mtls() {
    let server_identity =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate test server identity");
    let server_certificate: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));

    let client_identity =
        rcgen::generate_simple_self_signed(vec!["aegis-client".to_owned()])
            .expect("generate test client identity");
    let client_certificate: CertificateDer<'static> = client_identity.cert.der().clone();
    let client_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_identity.key_pair.serialize_der(),
    ));

    let mut server_roots = RootCertStore::empty();
    server_roots
        .add(server_certificate.clone())
        .expect("trust test server certificate");
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(client_certificate.clone())
        .expect("trust test client certificate");

    let provider = hybrid_provider();
    let client_config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client versions")
        .with_root_certificates(server_roots)
        .with_client_auth_cert(vec![client_certificate], client_private_key)
        .expect("configure client certificate");

    let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
        .build()
        .expect("build client certificate verifier");
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server versions")
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![server_certificate], server_private_key)
        .expect("configure server certificate");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mTLS server");
    let address = listener.local_addr().expect("mTLS server address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept mTLS client");
        let mut connection =
            ServerConnection::new(Arc::new(server_config)).expect("create TLS server");
        finish_server(&mut connection, &mut stream);
        assert!(
            connection
                .peer_certificates()
                .is_some_and(|chain| !chain.is_empty()),
            "server must authenticate a client certificate"
        );
        format!(
            "{:?}",
            connection
                .negotiated_key_exchange_group()
                .expect("server negotiated key exchange")
                .name()
        )
    });

    let mut stream = TcpStream::connect(address).expect("connect mTLS client");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut connection = ClientConnection::new(Arc::new(client_config), server_name)
        .expect("create TLS client");
    finish_client(&mut connection, &mut stream);
    assert!(
        connection
            .peer_certificates()
            .is_some_and(|chain| !chain.is_empty()),
        "client must authenticate the server certificate"
    );
    let client_group = format!(
        "{:?}",
        connection
            .negotiated_key_exchange_group()
            .expect("client negotiated key exchange")
            .name()
    );
    let server_group = server.join().expect("join mTLS server");

    assert_eq!(client_group, "X25519MLKEM768");
    assert_eq!(server_group, "X25519MLKEM768");
}

/// Assert that a TLS 1.3 server configured for mandatory client authentication
/// rejects either an absent client certificate or a certificate outside its
/// configured trust store. These remain isolated harness tests, not a
/// production certificate or identity-management profile.
fn assert_client_authentication_rejected(present_client_certificate: bool, trust_client_certificate: bool) {
    let server_identity =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate test server identity");
    let server_certificate: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));

    let client_identity =
        rcgen::generate_simple_self_signed(vec!["aegis-client".to_owned()])
            .expect("generate test client identity");
    let client_certificate: CertificateDer<'static> = client_identity.cert.der().clone();
    let client_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_identity.key_pair.serialize_der(),
    ));

    let mut server_roots = RootCertStore::empty();
    server_roots
        .add(server_certificate.clone())
        .expect("trust test server certificate");

    let mut client_roots = RootCertStore::empty();
    if trust_client_certificate {
        client_roots
            .add(client_certificate.clone())
            .expect("trust test client certificate");
    } else {
        let unrelated_identity =
            rcgen::generate_simple_self_signed(vec!["unrelated-root".to_owned()])
                .expect("generate unrelated test trust anchor");
        client_roots
            .add(unrelated_identity.cert.der().clone())
            .expect("add unrelated test trust anchor");
    }

    let provider = hybrid_provider();
    let client_builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client versions")
        .with_root_certificates(server_roots);
    let client_config = if present_client_certificate {
        client_builder
            .with_client_auth_cert(vec![client_certificate], client_private_key)
            .expect("configure client certificate")
    } else {
        client_builder.with_no_client_auth()
    };

    let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
        .build()
        .expect("build mandatory client certificate verifier");
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server versions")
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![server_certificate], server_private_key)
        .expect("configure server certificate");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind negative mTLS server");
    let address = listener.local_addr().expect("negative mTLS server address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept negative mTLS client");
        let mut connection =
            ServerConnection::new(Arc::new(server_config)).expect("create TLS server");
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                return true;
            }
        }
        false
    });

    let mut stream = TcpStream::connect(address).expect("connect negative mTLS client");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut connection =
        ClientConnection::new(Arc::new(client_config), server_name).expect("create TLS client");
    while connection.is_handshaking() {
        if connection.complete_io(&mut stream).is_err() {
            break;
        }
    }
    drop(stream);

    assert!(
        server.join().expect("join negative mTLS server"),
        "server unexpectedly accepted client authentication (certificate present: {present_client_certificate}, certificate trusted: {trust_client_certificate})"
    );
}

#[test]
fn tls13_hybrid_mtls_rejects_missing_client_certificate() {
    assert_client_authentication_rejected(false, false);
}

#[test]
fn tls13_hybrid_mtls_rejects_untrusted_client_certificate() {
    assert_client_authentication_rejected(true, false);
}

/// A trusted certificate is still rejected when its SAN does not match the
/// server name requested by the client. Trust-chain validation is not identity
/// validation by itself.
#[test]
fn tls13_hybrid_client_rejects_trusted_server_certificate_with_wrong_san() {
    let server_identity =
        rcgen::generate_simple_self_signed(vec!["not-localhost.invalid".to_owned()])
            .expect("generate wrong-SAN server identity");
    let server_certificate: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));

    let mut roots = RootCertStore::empty();
    roots.add(server_certificate.clone()).expect("trust wrong-SAN certificate");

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
        .with_single_cert(vec![server_certificate], server_private_key)
        .expect("configure wrong-SAN server certificate");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind wrong-SAN server");
    let address = listener.local_addr().expect("wrong-SAN server address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept wrong-SAN client");
        let mut connection =
            ServerConnection::new(Arc::new(server_config)).expect("create TLS server");
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                return;
            }
        }
        // The client must abort after detecting the SAN mismatch.
        panic!("server handshake unexpectedly completed despite client SAN rejection");
    });

    let mut stream = TcpStream::connect(address).expect("connect wrong-SAN client");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("expected server name");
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
    server.join().expect("join wrong-SAN server");
    assert!(rejected, "client accepted a trusted certificate with the wrong SAN");
}

/// Run one mTLS attempt with a single configured client trust anchor and
/// report whether the server completed authentication.
fn client_identity_is_accepted(
    presented_certificate: CertificateDer<'static>,
    presented_private_key: PrivateKeyDer<'static>,
    trusted_certificates: Vec<CertificateDer<'static>>,
) -> bool {
    let server_identity =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate rotation-test server identity");
    let server_certificate: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));

    let mut server_roots = RootCertStore::empty();
    server_roots.add(server_certificate.clone()).expect("trust server certificate");
    let mut client_roots = RootCertStore::empty();
    for trusted_certificate in trusted_certificates {
        client_roots.add(trusted_certificate).expect("add configured client trust anchor");
    }

    let provider = hybrid_provider();
    let client_config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client versions")
        .with_root_certificates(server_roots)
        .with_client_auth_cert(vec![presented_certificate], presented_private_key)
        .expect("configure presented rotation-test identity");
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
        .build()
        .expect("build rotated client verifier");
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server_certificate], server_private_key)
        .expect("configure rotation-test server");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind rotation-test server");
    let address = listener.local_addr().expect("rotation-test server address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept rotation-test client");
        let mut connection =
            ServerConnection::new(Arc::new(server_config)).expect("create rotation-test TLS server");
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                return false;
            }
        }
        connection.peer_certificates().is_some_and(|chain| !chain.is_empty())
    });

    let mut stream = TcpStream::connect(address).expect("connect rotation-test client");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut connection =
        ClientConnection::new(Arc::new(client_config), server_name).expect("create rotation-test TLS client");
    while connection.is_handshaking() {
        if connection.complete_io(&mut stream).is_err() {
            break;
        }
    }
    drop(stream);
    server.join().expect("join rotation-test server")
}

#[test]
fn tls13_hybrid_mtls_trust_rotation_accepts_new_and_rejects_retired_identity() {
    let old_identity =
        rcgen::generate_simple_self_signed(vec!["aegis-client-old".to_owned()])
            .expect("generate old client identity");
    let old_certificate: CertificateDer<'static> = old_identity.cert.der().clone();

    let new_identity =
        rcgen::generate_simple_self_signed(vec!["aegis-client-new".to_owned()])
            .expect("generate new client identity");
    let new_certificate: CertificateDer<'static> = new_identity.cert.der().clone();
    let new_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        new_identity.key_pair.serialize_der(),
    ));

    // After rotation, the verifier trusts only the new identity. The new
    // identity must authenticate, while the retired identity must not.
    assert!(client_identity_is_accepted(
        new_certificate.clone(),
        new_private_key,
        vec![new_certificate.clone()],
    ));
    assert!(!client_identity_is_accepted(
        old_certificate.clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            old_identity.key_pair.serialize_der(),
        )),
        vec![new_certificate],
    ));
}

/// During a planned overlap window, both trust anchors are accepted. Once the
/// old anchor is removed, the retired identity is rejected (covered by the
/// replacement test above). This is a configuration snapshot test, not a
/// live-reload or distributed propagation test.
#[test]
fn tls13_hybrid_mtls_trust_rotation_accepts_both_identities_during_overlap() {
    let old_identity = rcgen::generate_simple_self_signed(vec!["aegis-client-old".to_owned()])
        .expect("generate old overlap identity");
    let old_certificate: CertificateDer<'static> = old_identity.cert.der().clone();
    let old_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        old_identity.key_pair.serialize_der(),
    ));

    let new_identity = rcgen::generate_simple_self_signed(vec!["aegis-client-new".to_owned()])
        .expect("generate new overlap identity");
    let new_certificate: CertificateDer<'static> = new_identity.cert.der().clone();
    let new_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        new_identity.key_pair.serialize_der(),
    ));
    let overlap_trust = vec![old_certificate.clone(), new_certificate.clone()];

    assert!(client_identity_is_accepted(
        old_certificate,
        old_private_key,
        overlap_trust.clone(),
    ), "old identity should remain accepted during the overlap window");
    assert!(client_identity_is_accepted(
        new_certificate,
        new_private_key,
        overlap_trust,
    ), "replacement identity should be accepted during the overlap window");
}

/// Emergency trust-set removal: once a compromised identity is removed from
/// the verifier's configured trust anchors, it must no longer authenticate.
/// This is a verifier-configuration snapshot, not CRL/OCSP or live revocation.
#[test]
fn tls13_hybrid_mtls_emergency_removal_rejects_compromised_identity() {
    let compromised = rcgen::generate_simple_self_signed(vec!["aegis-client-compromised".to_owned()])
        .expect("generate compromised client identity");
    let compromised_certificate: CertificateDer<'static> = compromised.cert.der().clone();
    let compromised_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        compromised.key_pair.serialize_der(),
    ));

    let surviving = rcgen::generate_simple_self_signed(vec!["aegis-client-surviving".to_owned()])
        .expect("generate surviving client identity");
    let surviving_certificate: CertificateDer<'static> = surviving.cert.der().clone();

    // Emergency update removes the compromised trust anchor and retains only
    // the independently trusted surviving identity.
    assert!(!client_identity_is_accepted(
        compromised_certificate,
        compromised_private_key,
        vec![surviving_certificate],
    ), "compromised identity authenticated after removal from the trust set");
}

/// An expired client certificate must fail WebPKI validation even when its
/// self-signed certificate is present in the server's trust store.
#[test]
fn tls13_hybrid_mtls_rejects_expired_client_certificate() {
    use rcgen::{CertificateParams, KeyPair, date_time_ymd};

    let server_identity =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate test server identity");
    let server_certificate: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));

    let client_key = KeyPair::generate().expect("generate expired client key");
    let mut client_params =
        CertificateParams::new(vec!["expired-aegis-client".to_owned()])
            .expect("create expired client certificate parameters");
    client_params.not_before = date_time_ymd(2020, 1, 1);
    client_params.not_after = date_time_ymd(2020, 1, 2);
    let client_certificate = client_params
        .self_signed(&client_key)
        .expect("self-sign expired client certificate");
    let client_der: CertificateDer<'static> = client_certificate.der().clone();
    let client_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_key.serialize_der(),
    ));

    let mut server_roots = RootCertStore::empty();
    server_roots.add(server_certificate.clone()).expect("trust server certificate");
    let mut client_roots = RootCertStore::empty();
    client_roots.add(client_der.clone()).expect("trust expired client certificate");

    let provider = hybrid_provider();
    let client_config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client versions")
        .with_root_certificates(server_roots)
        .with_client_auth_cert(vec![client_der], client_private_key)
        .expect("configure expired client certificate");

    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
        .build()
        .expect("build client verifier");
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server_certificate], server_private_key)
        .expect("configure TLS server");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind expired-cert server");
    let address = listener.local_addr().expect("expired-cert server address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept expired-cert client");
        let mut connection =
            ServerConnection::new(Arc::new(server_config)).expect("create TLS server");
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                return true;
            }
        }
        false
    });

    let mut stream = TcpStream::connect(address).expect("connect expired-cert client");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let mut connection =
        ClientConnection::new(Arc::new(client_config), server_name).expect("create TLS client");
    while connection.is_handshaking() {
        if connection.complete_io(&mut stream).is_err() {
            break;
        }
    }
    drop(stream);

    assert!(
        server.join().expect("join expired-cert server"),
        "server accepted an expired client certificate despite its trust anchor being configured"
    );
}



/// A destination certificate signed by an issuer absent from the client's
/// configured trust store must be rejected. This is distinct from the wrong
/// SAN case: here the requested DNS name matches, but the issuer is untrusted.
#[test]
fn tls13_hybrid_client_rejects_destination_certificate_from_untrusted_issuer() {
    let server_identity =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate self-signed destination identity");
    let server_certificate: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_identity.key_pair.serialize_der(),
    ));

    // Deliberately do not add the destination certificate or its issuer to
    // the client's trust store.
    let roots = RootCertStore::empty();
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
        .with_single_cert(vec![server_certificate], server_private_key)
        .expect("configure self-signed destination certificate");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind untrusted-issuer server");
    let address = listener.local_addr().expect("untrusted-issuer server address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept untrusted-issuer client");
        let mut connection =
            ServerConnection::new(Arc::new(server_config)).expect("create TLS server");
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                return;
            }
        }
        panic!("server handshake unexpectedly completed with an untrusted destination issuer");
    });

    let mut stream = TcpStream::connect(address).expect("connect untrusted-issuer client");
    let server_name = ServerName::try_from("localhost".to_owned()).expect("expected server name");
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
    server.join().expect("join untrusted-issuer server");
    assert!(
        rejected,
        "client accepted a destination certificate whose issuer was not trusted"
    );
}
